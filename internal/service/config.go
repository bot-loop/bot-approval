// Package service는 approval-gate의 설정, HTTP 처리, 승인 문서 전달이다.
package service

import (
	"crypto/x509"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bot-loop/bot-approval/reqauth"
	"github.com/bot-loop/bot-approval/signature"
)

const (
	StoreSQLite   = "sqlite"
	StorePostgres = "postgres"

	envPrefix      = "APPROVAL_"
	maxTTLSecs     = 86400
	maxSecretBytes = 64 << 10
)

// Callers는 게이트를 부를 수 있는 호출자다.
const (
	CallerOntology = "ontology" // 제안 접수
	CallerRuntime  = "runtime"  // 버튼 전달
)

// secretRef는 비밀값 하나의 위치다. file과 env 중 하나만 채운다. env는 값을 담은 환경 변수의 이름이다.
type secretRef struct{ key, file, env string }

// Config는 환경 변수에서 읽은 설정이다. 비밀값은 LoadSecrets가 읽는다.
type Config struct {
	Listen           string
	Store            string // StoreSQLite, StorePostgres
	SQLitePath       string
	KeyID            string
	MaxTTL           time.Duration
	ActionsFile      string
	RulesFile        string
	UsersFile        string
	OwnersFile       string // 이슈 액션이 있으면 LoadFiles가 요구한다
	SlackAppID       string
	ProposalAPIURL   string
	ProposalAPIRoots *x509.CertPool // nil이면 시스템 인증서
	OutboxDir        string
	OTLPTracesURL    string

	databaseURL, seed, callerKeys, proposalKey secretRef
}

// Secrets는 설정이 가리키는 비밀값이다. 로그에 남기지 않는다.
type Secrets struct {
	DatabaseURL    string // postgres일 때만
	Seed           []byte
	CallerKeys     map[string][]reqauth.Key
	ProposalAPIKey reqauth.Key
}

var knownKeys = []string{
	"APPROVAL_LISTEN", "APPROVAL_STORE", "APPROVAL_SQLITE_PATH",
	"APPROVAL_DATABASE_URL_FILE", "APPROVAL_DATABASE_URL_ENV",
	"APPROVAL_KEY_ID", "APPROVAL_SEED_FILE", "APPROVAL_SEED_ENV", "APPROVAL_MAX_TTL_SECS",
	"APPROVAL_ACTIONS_FILE", "APPROVAL_RULES_FILE", "APPROVAL_USERS_FILE", "APPROVAL_OWNERS_FILE",
	"APPROVAL_SLACK_APP_ID",
	"APPROVAL_CALLER_KEYS_FILE", "APPROVAL_CALLER_KEYS_ENV",
	"APPROVAL_PROPOSAL_API_URL", "APPROVAL_PROPOSAL_API_KEY_FILE", "APPROVAL_PROPOSAL_API_KEY_ENV",
	"APPROVAL_PROPOSAL_API_CA_FILE", "APPROVAL_OUTBOX_DIR", "APPROVAL_OTLP_TRACES_URL",
}

// LoadConfig는 환경 변수를 읽고 검사한다. 빈 값은 없는 것으로 본다. 틀린 값은 모두 모아 돌려준다.
// 오류에는 키 이름만 넣고 값은 넣지 않는다. 비밀값을 잘못된 키에 넣었을 수 있다.
func LoadConfig() (Config, error) {
	var errs []error
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	for _, kv := range os.Environ() {
		if key, _, _ := strings.Cut(kv, "="); strings.HasPrefix(key, envPrefix) && !slices.Contains(knownKeys, key) {
			fail("모르는 설정 키 %s", key)
		}
	}
	required := func(key string) string {
		v := os.Getenv(key)
		if v == "" {
			fail("%s 없음", key)
		}
		return v
	}
	secret := func(key string) secretRef {
		ref := secretRef{key: key, file: os.Getenv(key + "_FILE"), env: os.Getenv(key + "_ENV")}
		if (ref.file == "") == (ref.env == "") {
			fail("%s_FILE과 %s_ENV 중 하나만 지정해야 함", key, key)
		}
		if strings.HasPrefix(ref.env, envPrefix) {
			fail("%s_ENV가 가리키는 이름은 %s로 시작할 수 없음", key, envPrefix)
		}
		return ref
	}

	c := Config{
		Listen:         required("APPROVAL_LISTEN"),
		Store:          required("APPROVAL_STORE"),
		KeyID:          required("APPROVAL_KEY_ID"),
		ActionsFile:    required("APPROVAL_ACTIONS_FILE"),
		RulesFile:      required("APPROVAL_RULES_FILE"),
		UsersFile:      required("APPROVAL_USERS_FILE"),
		OwnersFile:     os.Getenv("APPROVAL_OWNERS_FILE"),
		SlackAppID:     required("APPROVAL_SLACK_APP_ID"),
		ProposalAPIURL: required("APPROVAL_PROPOSAL_API_URL"),
		OutboxDir:      required("APPROVAL_OUTBOX_DIR"),
		OTLPTracesURL:  required("APPROVAL_OTLP_TRACES_URL"),
		seed:           secret("APPROVAL_SEED"),
		callerKeys:     secret("APPROVAL_CALLER_KEYS"),
		proposalKey:    secret("APPROVAL_PROPOSAL_API_KEY"),
	}
	switch c.Store {
	case StoreSQLite:
		c.SQLitePath = required("APPROVAL_SQLITE_PATH")
	case StorePostgres:
		c.databaseURL = secret("APPROVAL_DATABASE_URL")
	case "":
	default:
		fail("APPROVAL_STORE는 sqlite나 postgres여야 함")
	}
	if c.Listen != "" {
		host, port, err := net.SplitHostPort(c.Listen)
		if _, perr := strconv.ParseUint(port, 10, 16); err != nil || host == "" || perr != nil {
			fail("APPROVAL_LISTEN은 <주소>:<포트>여야 함")
		}
	}
	if v := required("APPROVAL_MAX_TTL_SECS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxTTLSecs {
			fail("APPROVAL_MAX_TTL_SECS는 1~%d여야 함", maxTTLSecs)
		}
		c.MaxTTL = time.Duration(n) * time.Second
	}
	if path := os.Getenv("APPROVAL_PROPOSAL_API_CA_FILE"); path != "" {
		pem, err := os.ReadFile(path)
		pool := x509.NewCertPool()
		if err != nil || !pool.AppendCertsFromPEM(pem) {
			fail("APPROVAL_PROPOSAL_API_CA_FILE을 PEM 인증서로 읽지 못함")
		}
		c.ProposalAPIRoots = pool
	}
	return c, errors.Join(errs...)
}

// checkSecretFile은 소유자만 읽는 일반 파일인지 본다. 경로는 오류에 넣지 않는다.
func checkSecretFile(ref secretRef) error {
	info, err := os.Stat(ref.file)
	if err != nil {
		return fmt.Errorf("%s_FILE을 읽지 못함", ref.key)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s_FILE은 소유자만 읽는 일반 파일이어야 함(0600)", ref.key)
	}
	return nil
}

func checkSecretEnv(ref secretRef) error {
	if os.Getenv(ref.env) == "" {
		return fmt.Errorf("%s_ENV가 가리키는 환경 변수가 없거나 빔", ref.key)
	}
	return nil
}

func (ref secretRef) read() (string, error) {
	if ref.env != "" {
		if err := checkSecretEnv(ref); err != nil {
			return "", err
		}
		return strings.TrimSpace(os.Getenv(ref.env)), nil
	}
	if err := checkSecretFile(ref); err != nil {
		return "", err
	}
	f, err := os.Open(ref.file)
	if err != nil {
		return "", fmt.Errorf("%s_FILE을 읽지 못함", ref.key)
	}
	defer f.Close() //nolint:errcheck // 읽기 전용
	b, err := io.ReadAll(io.LimitReader(f, maxSecretBytes+1))
	if err != nil || len(b) > maxSecretBytes {
		return "", fmt.Errorf("%s_FILE을 읽지 못했거나 너무 큼", ref.key)
	}
	return strings.TrimSpace(string(b)), nil
}

func (c Config) readSeed() ([]byte, error) {
	if c.seed.env != "" {
		if err := checkSecretEnv(c.seed); err != nil {
			return nil, err
		}
		return signature.SeedFromEnv(c.seed.env)
	}
	if err := checkSecretFile(c.seed); err != nil {
		return nil, err
	}
	return signature.SeedFromFile(c.seed.file)
}

// LoadSecrets는 비밀값을 읽고 형식을 검사한다. 오류에 읽은 값을 넣지 않는다.
func (c Config) LoadSecrets() (Secrets, error) {
	var (
		s   Secrets
		err error
	)
	if s.Seed, err = c.readSeed(); err != nil {
		return Secrets{}, err
	}
	raw, err := c.callerKeys.read()
	if err != nil {
		return Secrets{}, err
	}
	if s.CallerKeys, err = parseCallerKeys(raw); err != nil {
		return Secrets{}, err
	}
	raw, err = c.proposalKey.read()
	if err != nil {
		return Secrets{}, err
	}
	if s.ProposalAPIKey, err = reqauth.ParseKey(raw); err != nil {
		return Secrets{}, fmt.Errorf("APPROVAL_PROPOSAL_API_KEY: %w", err)
	}
	if c.Store == StorePostgres {
		if s.DatabaseURL, err = c.databaseURL.read(); err != nil {
			return Secrets{}, err
		}
		if err := checkDatabaseURL(s.DatabaseURL); err != nil {
			return Secrets{}, err
		}
	}
	return s, nil
}

func parseCallerKeys(raw string) (map[string][]reqauth.Key, error) {
	bad := errors.New(`APPROVAL_CALLER_KEYS는 {"ontology":[<16진 64자>],"runtime":[...]}이고 호출자마다 키 하나나 둘이어야 함`)
	var in map[string][]string
	if err := json.Unmarshal([]byte(raw), &in); err != nil || len(in) != 2 {
		return nil, bad
	}
	out := map[string][]reqauth.Key{}
	for _, caller := range []string{CallerOntology, CallerRuntime} {
		if n := len(in[caller]); n < 1 || n > 2 {
			return nil, bad
		}
		for _, text := range in[caller] {
			k, err := reqauth.ParseKey(text)
			if err != nil {
				return nil, bad
			}
			out[caller] = append(out[caller], k)
		}
	}
	return out, nil
}

// checkDatabaseURL은 서버 인증서를 이름까지 확인하는 접속만 받는다. 루프백과 유닉스 소켓은 예외다.
// pgx가 대체 접속을 만드는 sslmode(빈 값, prefer, allow)는 평문 대체 접속까지 봐야 걸러진다.
func checkDatabaseURL(dsn string) error {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return errors.New("APPROVAL_DATABASE_URL 형식 오류")
	}
	cc := cfg.ConnConfig
	ok := func(host string, verified bool) bool {
		ip := net.ParseIP(host)
		return verified || host == "localhost" || (ip != nil && ip.IsLoopback()) || strings.HasPrefix(host, "/")
	}
	good := ok(cc.Host, cc.TLSConfig != nil && !cc.TLSConfig.InsecureSkipVerify)
	for _, f := range cc.Fallbacks {
		good = good && ok(f.Host, f.TLSConfig != nil && !f.TLSConfig.InsecureSkipVerify)
	}
	if !good {
		return errors.New("APPROVAL_DATABASE_URL은 sslmode=verify-full이어야 함(루프백·유닉스 소켓은 예외)")
	}
	return nil
}
