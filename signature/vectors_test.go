package signature

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// 테스트 키는 RFC 8032 7.1 TEST 1의 공개 시험 키다. 실제 키가 아니다.
const (
	testSeedHex = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
	testPubHex  = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
	testKeyID   = "bot-approval-test"
)

func testSeed(t testing.TB) []byte {
	t.Helper()
	b, err := hex.DecodeString(testSeedHex)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func testSigner(t testing.TB, mutate ...func(*Config)) *Signer {
	t.Helper()
	cfg := Config{KeyID: testKeyID, Seed: testSeed(t), MaxTTL: 24 * time.Hour}
	for _, m := range mutate {
		m(&cfg)
	}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type vector struct {
	Name         string `json:"name"`
	Envelope     string `json:"envelope"`
	Now          int64  `json:"now"`
	MinApprovers int    `json:"min_approvers"`
	Expect       string `json:"expect"`
}

type wireEnvelope struct {
	V       int    `json:"v"`
	KeyID   string `json:"key_id"`
	Payload string `json:"payload"`
	Sig     string `json:"sig"`
}

// 벡터 출처: bot-loop/bot-guard main cda16fa34689e50cd31930b4bfb9f1c61f8c5791
// testdata/approval/v1/vectors.json 을 그대로 복사했다. 갱신하면 README의 SHA도 함께 바꾼다.
func loadVectors(t *testing.T) []vector {
	t.Helper()
	raw, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vs []vector
	if err := json.Unmarshal(raw, &vs); err != nil {
		t.Fatal(err)
	}
	if len(vs) < 7 {
		t.Fatalf("벡터가 %d개뿐", len(vs))
	}
	return vs
}

// Rust 검증기와 같은 입력에서 Go가 바이트 단위로 같은 봉투·서명을 내는지 본다.
func TestVectors_ByteForByte(t *testing.T) {
	s := testSigner(t)
	pub := ed25519.PublicKey(mustHex(t, testPubHex))
	ok := 0
	for _, v := range loadVectors(t) {
		t.Run(v.Name, func(t *testing.T) {
			var env wireEnvelope
			if err := json.Unmarshal([]byte(v.Envelope), &env); err != nil {
				t.Fatal(err)
			}
			payload, err := base64.RawURLEncoding.DecodeString(env.Payload)
			if err != nil {
				t.Fatal(err)
			}
			sig, err := base64.RawURLEncoding.DecodeString(env.Sig)
			if err != nil {
				t.Fatal(err)
			}
			// 서명이 유효해야 하는 벡터와 아닌 벡터가 기대대로 갈린다.
			valid := ed25519.Verify(pub, append([]byte(Domain), payload...), sig)
			if valid != (v.Expect != "bad_signature") {
				t.Fatalf("서명 유효 %v, 기대 %q", valid, v.Expect)
			}
			if !valid {
				return
			}
			// payload 바이트에 다시 서명하면 벡터의 봉투와 한 글자도 다르지 않다.
			got, err := s.signBytes(payload)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != v.Envelope {
				t.Fatalf("봉투 불일치\n got: %s\nwant: %s", got, v.Envelope)
			}
			if v.Expect != "ok" {
				return
			}
			ok++
			// 필드에서 payload를 만들어 서명해도 같은 봉투가 나온다(필드 순서·직렬화 포함).
			var p Payload
			dec := json.NewDecoder(strings.NewReader(string(payload)))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&p); err != nil {
				t.Fatal(err)
			}
			got, err = s.Sign(p)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != v.Envelope {
				t.Fatalf("Payload에서 만든 봉투 불일치\n got: %s\nwant: %s", got, v.Envelope)
			}
		})
	}
	if ok < 2 {
		t.Fatalf("ok 벡터 %d개만 확인함", ok)
	}
}

func mustHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPublicKey_MatchesRFC8032(t *testing.T) {
	s := testSigner(t)
	want := base64.RawURLEncoding.EncodeToString(mustHex(t, testPubHex))
	if s.PublicKey() != want {
		t.Fatalf("공개 키 %s, 기대 %s", s.PublicKey(), want)
	}
	snippet := s.GuardConfigKey()
	for _, part := range []string{"[[approval.keys]]", `id = "bot-approval-test"`, `public_key = "` + want + `"`} {
		if !strings.Contains(snippet, part) {
			t.Fatalf("설정 조각에 %q 없음: %s", part, snippet)
		}
	}
}
