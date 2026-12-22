package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// RFC 8032 7.1 TEST 1 공개 시험 키. 실제 키가 아니다.
const (
	seedHex = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
	wantPub = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
)

func TestRun_PrintsOnlyPublicKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "seed")
	if err := os.WriteFile(path, []byte(seedHex+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if err := run([]string{"-key-id", "bot-approval-2027-01", "-seed-file", path}, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	want := "[[approval.keys]]\nid = \"bot-approval-2027-01\"\npublic_key = \"" + wantPub + "\"\n"
	if out.String() != want {
		t.Fatalf("출력\n%q\n기대\n%q", out.String(), want)
	}
	if strings.Contains(out.String()+errOut.String(), seedHex) {
		t.Fatal("시드가 출력에 나옴")
	}
}

func TestRun_Env(t *testing.T) {
	t.Setenv("TEST_PUBKEY_SEED", seedHex)
	var out bytes.Buffer
	if err := run([]string{"-key-id", "k", "-seed-env", "TEST_PUBKEY_SEED"}, &out, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), wantPub) {
		t.Fatal(out.String())
	}
}

func TestRun_Errors(t *testing.T) {
	for name, args := range map[string][]string{
		"시드 지정 없음":  {"-key-id", "k"},
		"둘 다 지정":    {"-key-id", "k", "-seed-file", "a", "-seed-env", "B"},
		"key-id 없음": {"-seed-env", "B"},
	} {
		if err := run(args, &bytes.Buffer{}, &bytes.Buffer{}); err == nil {
			t.Fatalf("%s: 오류 없음", name)
		}
	}
}
