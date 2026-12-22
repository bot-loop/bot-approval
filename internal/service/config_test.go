package service

import (
	"os"
	"strings"
	"testing"
	"time"
)

func hexKey(pair string) string { return strings.Repeat(pair, 32) }

// setEnv는 APPROVAL_ 키를 모두 지우고 env만 둔다.
func setEnv(t *testing.T, env map[string]string) {
	t.Helper()
	for _, kv := range os.Environ() {
		if key, _, _ := strings.Cut(kv, "="); strings.HasPrefix(key, "APPROVAL_") {
			t.Setenv(key, "")
			if err := os.Unsetenv(key); err != nil {
				t.Fatal(err)
			}
		}
	}
	for k, v := range env {
		t.Setenv(k, v)
	}
}

func validEnv(t *testing.T) map[string]string {
	t.Helper()
	t.Setenv("TEST_SEED", hexKey("0a"))
	t.Setenv("TEST_CALLERS", `{"ontology":["`+hexKey("0b")+`"],"runtime":["`+hexKey("0c")+`","`+hexKey("0d")+`"]}`)
	return map[string]string{
		"APPROVAL_LISTEN": "127.0.0.1:0", "APPROVAL_STORE": "sqlite", "APPROVAL_SQLITE_PATH": "a.db",
		"APPROVAL_KEY_ID": "k1", "APPROVAL_SEED_ENV": "TEST_SEED", "APPROVAL_MAX_TTL_SECS": "3600",
		"APPROVAL_ACTIONS_FILE": "a.json", "APPROVAL_RULES_FILE": "r.json", "APPROVAL_USERS_FILE": "u.json",
		"APPROVAL_SLACK_APP_ID": "A0001", "APPROVAL_CALLER_KEYS_ENV": "TEST_CALLERS",
		"APPROVAL_PROPOSAL_API_URL":      "https://ontology",
		"APPROVAL_PROPOSAL_API_KEY_FILE": writeFile(t, "key", hexKey("0e")+"\n", 0o600),
		"APPROVAL_OUTBOX_DIR":            "out", "APPROVAL_OTLP_TRACES_URL": "http://127.0.0.1:4318/v1/traces",
	}
}

func loadAll(t *testing.T, env map[string]string) (Config, Secrets, error) {
	t.Helper()
	setEnv(t, env)
	c, err := LoadConfig()
	if err != nil {
		return c, Secrets{}, err
	}
	s, err := c.LoadSecrets()
	return c, s, err
}

func postgresEnv(t *testing.T, dsn string) map[string]string {
	t.Helper()
	env := validEnv(t)
	delete(env, "APPROVAL_SQLITE_PATH")
	env["APPROVAL_STORE"] = "postgres"
	env["APPROVAL_DATABASE_URL_FILE"] = writeFile(t, "dsn", dsn+"\n", 0o600)
	return env
}

func TestConfig_Valid(t *testing.T) {
	c, s, err := loadAll(t, validEnv(t))
	if err != nil {
		t.Fatal(err)
	}
	if c.MaxTTL != time.Hour || c.Store != StoreSQLite || c.ProposalAPIRoots != nil {
		t.Fatalf("%+v", c)
	}
	if len(s.Seed) != 32 || len(s.CallerKeys["ontology"]) != 1 || len(s.CallerKeys["runtime"]) != 2 || s.DatabaseURL != "" {
		t.Fatal("비밀값이 다름")
	}
	_, s, err = loadAll(t, postgresEnv(t, "postgres://u:p@db.internal/a?sslmode=verify-full"))
	if err != nil || s.DatabaseURL != "postgres://u:p@db.internal/a?sslmode=verify-full" {
		t.Fatalf("postgres: %v", err)
	}
}

func TestConfig_RequiresEveryKey(t *testing.T) {
	for key := range validEnv(t) {
		env := validEnv(t)
		delete(env, key)
		name := strings.TrimSuffix(strings.TrimSuffix(key, "_FILE"), "_ENV")
		if _, _, err := loadAll(t, env); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s 없이: %v", key, err)
		}
	}
}

func TestConfig_RejectsUnknownKey(t *testing.T) {
	env := validEnv(t)
	env["APPROVAL_SQLITE_PTAH"] = "x"
	if _, _, err := loadAll(t, env); err == nil || !strings.Contains(err.Error(), "APPROVAL_SQLITE_PTAH") {
		t.Fatalf("오타 키: %v", err)
	}
}

func TestConfig_RejectsBadValues(t *testing.T) {
	cases := [][2]string{
		{"APPROVAL_STORE", "memory"},
		{"APPROVAL_LISTEN", ":8080"}, {"APPROVAL_LISTEN", "127.0.0.1"}, {"APPROVAL_LISTEN", "127.0.0.1:http"},
		{"APPROVAL_MAX_TTL_SECS", "0"}, {"APPROVAL_MAX_TTL_SECS", "86401"}, {"APPROVAL_MAX_TTL_SECS", "1h"},
		{"APPROVAL_SEED_FILE", "x"}, // SEED_ENV와 함께
		{"APPROVAL_SEED_ENV", "APPROVAL_KEY_ID"}, {"APPROVAL_SEED_ENV", "TEST_NOT_SET"},
		{"APPROVAL_PROPOSAL_API_CA_FILE", "/nonexistent"},
		{"APPROVAL_PROPOSAL_API_CA_FILE", writeFile(t, "ca", "not pem", 0o600)},
	}
	for _, c := range cases {
		env := validEnv(t)
		env[c[0]] = c[1]
		if _, _, err := loadAll(t, env); err == nil {
			t.Errorf("%s=%s: 받음", c[0], c[1])
		}
	}
	for name, raw := range map[string]string{
		"runtime 없음": `{"ontology":["` + hexKey("0b") + `"]}`,
		"키 셋":        `{"ontology":["` + hexKey("0b") + `"],"runtime":["` + hexKey("0c") + `","` + hexKey("0d") + `","` + hexKey("0e") + `"]}`,
		"키 없음":       `{"ontology":[],"runtime":["` + hexKey("0c") + `"]}`,
		"모르는 호출자":    `{"ontology":["` + hexKey("0b") + `"],"other":["` + hexKey("0c") + `"]}`,
		"짧은 키":       `{"ontology":["0b"],"runtime":["` + hexKey("0c") + `"]}`,
	} {
		env := validEnv(t)
		t.Setenv("TEST_CALLERS", raw)
		if _, _, err := loadAll(t, env); err == nil {
			t.Errorf("%s: 받음", name)
		}
	}
}

func TestConfig_RejectsUnverifiedDatabaseTLS(t *testing.T) {
	for _, dsn := range []string{
		"postgres://u:p@db.internal/a",
		"postgres://u:p@db.internal/a?sslmode=disable",
		"postgres://u:p@db.internal/a?sslmode=prefer",
		"postgres://u:p@db.internal/a?sslmode=allow",
		"postgres://u:p@db.internal/a?sslmode=require",
		"postgres://u:p@db.internal/a?sslmode=verify-ca",
		"postgres://u:p@127.0.0.1,db.internal/a?sslmode=disable",
		"host=db.internal user=u dbname=a sslmode=disable",
	} {
		if _, _, err := loadAll(t, postgresEnv(t, dsn)); err == nil {
			t.Errorf("받음: %s", dsn)
		}
	}
	for _, dsn := range []string{
		"postgres://u:p@db.internal/a?sslmode=verify-full",
		"postgres://u:p@127.0.0.1:5432/a?sslmode=disable",
		"postgres://u:p@localhost/a",
		"postgres://u:p@[::1]/a?sslmode=disable",
		"host=/var/run/postgresql user=u dbname=a",
	} {
		if _, _, err := loadAll(t, postgresEnv(t, dsn)); err != nil {
			t.Errorf("거부: %s %v", dsn, err)
		}
	}
}

func TestConfig_RejectsReadableSecretFile(t *testing.T) {
	values := map[string]string{
		"APPROVAL_SEED":             hexKey("0a"),
		"APPROVAL_CALLER_KEYS":      `{"ontology":["` + hexKey("0b") + `"],"runtime":["` + hexKey("0c") + `"]}`,
		"APPROVAL_PROPOSAL_API_KEY": hexKey("0e"),
		"APPROVAL_DATABASE_URL":     "postgres://u:p@localhost/a",
	}
	for name, value := range values {
		for _, mode := range []os.FileMode{0o600, 0o640, 0o604} {
			env := postgresEnv(t, "postgres://u:p@localhost/a")
			delete(env, name+"_ENV")
			path := writeFile(t, "secret", value, 0o600)
			if err := os.Chmod(path, mode); err != nil { // umask와 무관하게 고정
				t.Fatal(err)
			}
			env[name+"_FILE"] = path
			if _, _, err := loadAll(t, env); (err == nil) != (mode == 0o600) {
				t.Errorf("%s %o: %v", name, mode, err)
			}
		}
	}
}

func TestConfig_ErrorsHideSecrets(t *testing.T) {
	const marker = "feedfacecafe"
	bad := map[string]string{
		"APPROVAL_SEED":             marker,
		"APPROVAL_CALLER_KEYS":      `{"ontology":["` + marker + `"],"runtime":[1]}`,
		"APPROVAL_PROPOSAL_API_KEY": marker,
		"APPROVAL_DATABASE_URL":     "postgres://u:" + marker + "@db.internal/a?sslmode=disable",
	}
	check := func(name string, env map[string]string) {
		t.Helper()
		_, _, err := loadAll(t, env)
		if err == nil {
			t.Errorf("%s: 받음", name)
		} else if strings.Contains(err.Error(), marker) {
			t.Errorf("%s: 오류에 값이 있음: %v", name, err)
		}
	}
	for name, value := range bad {
		env := postgresEnv(t, "postgres://u:p@localhost/a")
		delete(env, name+"_ENV")
		env[name+"_FILE"] = writeFile(t, "secret", value, 0o600)
		check(name, env)
		// 값을 변수 이름이나 파일 경로 자리에 넣은 경우
		delete(env, name+"_FILE")
		env[name+"_ENV"] = marker
		check(name+"_ENV", env)
		delete(env, name+"_ENV")
		env[name+"_FILE"] = "/nonexistent/" + marker
		check(name+"_FILE", env)
	}
	check("형식이 틀린 접속 문자열", postgresEnv(t, "postgres://u:"+marker+"@[bad/a"))
}
