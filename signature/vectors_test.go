package signature

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bot-loop/bot-approval/approval"
)

// 테스트 키는 RFC 8032 7.1 TEST 1의 공개 시험 키다. 실제 키가 아니다.
const (
	testSeedHex = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
	testPubHex  = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
	testKeyID   = "bot-approval-test"
	typeVersion = "0123456789abcdef"
)

func testDetail() ActionDetail {
	return ActionDetail{
		TypeVersion: typeVersion,
		Params:      Params{StringParam("cidr", "203.0.113.10/32"), IntParam("ttl", 86400)},
	}
}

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
	cfg := Config{
		KeyID: testKeyID, Seed: testSeed(t), MaxTTL: 24 * time.Hour,
		Action: func(approval.Record) (ActionDetail, error) { return testDetail(), nil },
	}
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

// 벡터 출처: bot-loop/bot-guard 04e23b3108dc6fcd009b2ff689035a5b7b8ab70b(PR #27)
// docs/design/tasks/bg-v2.md 부록. 원본 testdata/approval/v2/vectors.json이 main에 들어오면
// 그 사본으로 바꾸고 이 SHA와 README의 SHA를 함께 바꾼다.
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
	return vs
}

// vectorNames는 계약이 정한 벡터 31개다. 벡터를 빼거나 더하면 실패한다.
var vectorNames = []string{
	"정상 1명", "정상 2명", "params 정의 순서", "params 정수 경계", "문자열 이스케이프", "정책 승인과 첨부",
	"필드 변조", "v1 접두사로 서명", "봉투 버전 1", "만료", "승인자 부족",
	"payload 모르는 필드", "payload 필드 누락", "attachments 모르는 필드",
	"params 중복 키", "params 소수", "params 지수", "params 음의 영", "params 불리언", "params null", "params 중첩",
	"params 정수 범위 밖", "params i64 밖", "action_type_version 형식", "정책 승인 버전 불일치", "정책 승인 금지 액션",
	"해석 불가 payload와 위조 서명", "봉투 모르는 필드", "봉투 배열", "payload 배열", "attachments 배열",
}

func findVector(t *testing.T, name string) vector {
	t.Helper()
	for _, v := range loadVectors(t) {
		if v.Name == name {
			return v
		}
	}
	t.Fatalf("벡터 %q 없음", name)
	return vector{}
}

func openVector(t *testing.T, v vector) (wireEnvelope, []byte) {
	t.Helper()
	var env wireEnvelope
	if err := json.Unmarshal([]byte(v.Envelope), &env); err != nil {
		t.Fatal(err)
	}
	payload, err := base64.RawURLEncoding.DecodeString(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	return env, payload
}

// Rust 검증기와 같은 입력에서 Go가 바이트 단위로 같은 봉투·서명을 내는지 본다.
func TestVectors_ByteForByte(t *testing.T) {
	s := testSigner(t)
	resigned, reissued := 0, 0
	for _, v := range loadVectors(t) {
		// 서명이 틀렸거나 봉투 형식 자체가 깨진 벡터는 다시 서명해 비교할 대상이 아니다.
		if v.Expect == codeBadSignature || v.Expect == codeUnsupportedVersion || v.Expect == codeMalformedEnvelope {
			continue
		}
		t.Run(v.Name, func(t *testing.T) {
			_, payload := openVector(t, v)
			got, err := s.signBytes(payload)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != v.Envelope {
				t.Fatalf("봉투 불일치\n got: %s\nwant: %s", got, v.Envelope)
			}
			resigned++
			if v.Expect != "ok" {
				return
			}
			// 필드에서 payload를 만들어 서명해도 같은 봉투가 나온다(필드 순서·직렬화 포함).
			p, err := parsePayload(payload)
			if err != nil {
				t.Fatal(err)
			}
			got, err = s.Sign(p)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != v.Envelope {
				t.Fatalf("Payload에서 만든 봉투 불일치\n got: %s\nwant: %s", got, v.Envelope)
			}
			reissued++
		})
	}
	if resigned != 25 || reissued != 6 {
		t.Fatalf("다시 서명 %d개, 다시 발급 %d개", resigned, reissued)
	}
}

func TestVectors_VerifyCodes(t *testing.T) {
	vs := loadVectors(t)
	names := make([]string, len(vs))
	for i, v := range vs {
		names[i] = v.Name
	}
	want := slices.Clone(vectorNames)
	slices.Sort(names)
	slices.Sort(want)
	if !slices.Equal(names, want) {
		t.Fatalf("벡터 이름이 계약과 다름\n got: %q\nwant: %q", names, want)
	}
	for _, v := range vs {
		t.Run(v.Name, func(t *testing.T) {
			ver := testVerifier(t, func(c *VerifierConfig) { c.MinApprovers = v.MinApprovers })
			got, err := ver.Verify([]byte(v.Envelope), time.Unix(v.Now, 0))
			code := "ok"
			var verr *VerifyError
			if errors.As(err, &verr) {
				code = verr.Code
			} else if err != nil {
				t.Fatal(err)
			}
			if code != v.Expect {
				t.Fatalf("%s, 기대 %s", code, v.Expect)
			}
			if err != nil && !reflect.DeepEqual(got, Verified{}) {
				t.Fatalf("거부했는데 문서를 돌려줌: %+v", got)
			}
			if err == nil && (got.KeyID != testKeyID || got.Payload.ProposalID != "prop-0001") {
				t.Fatalf("문서 %+v", got)
			}
		})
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
