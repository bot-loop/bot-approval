package signature

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseSeed(t *testing.T) {
	want := testSeed(t)
	b64 := base64.RawURLEncoding.EncodeToString(want)
	for name, in := range map[string]string{"16진": testSeedHex, "base64url": b64, "공백·줄바꿈": " " + testSeedHex + "\n"} {
		got, err := ParseSeed(in)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	secret := "zz" + testSeedHex[2:]
	for name, in := range map[string]string{
		"빈 값": "", "짧음": testSeedHex[:62], "16진 아님": secret,
		"base64 패딩": b64 + "=", "base64 비정규 꼬리": b64[:42] + "B",
	} {
		_, err := ParseSeed(in)
		if err == nil {
			t.Fatalf("%s: 받아들임", name)
		}
		if strings.Contains(err.Error(), in) && in != "" {
			t.Fatalf("%s: 오류에 입력이 섞임: %v", name, err)
		}
	}
}

func TestSeedFromFile(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	got, err := SeedFromFile(write("ok", testSeedHex+"\n", 0o600))
	if err != nil || !bytes.Equal(got, testSeed(t)) {
		t.Fatalf("정상 파일: %v", err)
	}
	if _, err := SeedFromFile(write("open", testSeedHex, 0o644)); !errors.Is(err, ErrSeedMode) {
		t.Fatalf("읽기 권한이 넓은 파일을 받아들임: %v", err)
	}
	if _, err := SeedFromFile(write("empty", "", 0o600)); !errors.Is(err, ErrSeedEmpty) {
		t.Fatalf("빈 파일: %v", err)
	}
	bad := "zz" + testSeedHex[2:]
	_, err = SeedFromFile(write("bad", bad, 0o600))
	if !errors.Is(err, ErrSeedFormat) || strings.Contains(err.Error(), bad) {
		t.Fatalf("형식 오류: %v", err)
	}
	if _, err := SeedFromFile(filepath.Join(dir, "none")); err == nil {
		t.Fatal("없는 파일을 받아들임")
	}
}

func TestSeedFromEnv(t *testing.T) {
	t.Setenv("TEST_APPROVAL_SEED", testSeedHex)
	got, err := SeedFromEnv("TEST_APPROVAL_SEED")
	if err != nil || !bytes.Equal(got, testSeed(t)) {
		t.Fatalf("정상: %v", err)
	}
	if _, err := SeedFromEnv("TEST_APPROVAL_SEED_NONE"); err == nil {
		t.Fatal("없는 변수를 받아들임")
	}
	t.Setenv("TEST_APPROVAL_SEED", "zz"+testSeedHex[2:])
	if _, err := SeedFromEnv("TEST_APPROVAL_SEED"); err == nil || strings.Contains(err.Error(), testSeedHex[2:]) {
		t.Fatalf("형식 오류: %v", err)
	}
}

func TestSigner_NeverPrintsKey(t *testing.T) {
	s := testSigner(t)
	seedB64 := base64.RawURLEncoding.EncodeToString(testSeed(t))
	for _, out := range []string{
		fmt.Sprintf("%v", s), fmt.Sprintf("%+v", s), fmt.Sprintf("%#v", s), s.String(),
		fmt.Sprintf("%v", *s), fmt.Sprintf("%+v", []*Signer{s}),
	} {
		if strings.Contains(out, testSeedHex) || strings.Contains(out, seedB64) || strings.Contains(out, "157 97 177") {
			t.Fatalf("키가 출력에 나옴: %s", out)
		}
	}
}

func TestNew_Validates(t *testing.T) {
	cases := map[string]struct {
		mutate func(*Config)
		want   error
	}{
		"key_id 빈 값": {func(c *Config) { c.KeyID = "" }, ErrBadKeyID},
		"key_id 따옴표": {func(c *Config) { c.KeyID = `a"b` }, ErrBadKeyID},
		"시드 31바이트":   {func(c *Config) { c.Seed = c.Seed[:31] }, ErrBadSeed},
		"MaxTTL 0":   {func(c *Config) { c.MaxTTL = 0 }, ErrBadMaxTTL},
	}
	for name, c := range cases {
		cfg := Config{KeyID: testKeyID, Seed: testSeed(t), MaxTTL: time.Hour}
		c.mutate(&cfg)
		if _, err := New(cfg); !errors.Is(err, c.want) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}
