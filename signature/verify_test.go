package signature

import (
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"maps"
	"strings"
	"testing"
	"time"
)

var verifyAt = time.Unix(1800000010, 0)

func testVerifier(t *testing.T, mutate ...func(*VerifierConfig)) *Verifier {
	t.Helper()
	cfg := VerifierConfig{
		Keys:         map[string]string{testKeyID: base64.RawURLEncoding.EncodeToString(mustHex(t, testPubHex))},
		MinApprovers: 1, MaxTTL: 24 * time.Hour, ClockSkew: time.Minute,
		Actions: vectorDefs(t),
	}
	for _, m := range mutate {
		m(&cfg)
	}
	v, err := NewVerifier(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func wantVerifyError(t *testing.T, err error, want VerifyError) {
	t.Helper()
	var got *VerifyError
	if !errors.As(err, &got) || *got != want {
		t.Fatalf("오류 %v, 기대 %+v", err, want)
	}
}

func signRaw(t *testing.T, payload string) []byte {
	t.Helper()
	env, err := testSigner(t).signBytes([]byte(payload))
	if err != nil {
		t.Fatal(err)
	}
	return env
}

// 기준 문서 A(정상 1명)와 B(정책 승인과 첨부)의 payload.
func basePayload(t *testing.T, name string) string {
	t.Helper()
	_, payload := openVector(t, findVector(t, name))
	return string(payload)
}

func verifyVector(t *testing.T, name string) error {
	t.Helper()
	_, err := testVerifier(t).Verify([]byte(findVector(t, name).Envelope), verifyAt)
	return err
}

func TestVerify_RejectsV1Prefix(t *testing.T) {
	wantVerifyError(t, verifyVector(t, "v1 접두사로 서명"), VerifyError{Code: codeBadSignature})
	wantVerifyError(t, verifyVector(t, "봉투 버전 1"), VerifyError{Code: codeUnsupportedVersion})
}

func TestVerify_RejectsUnknownField(t *testing.T) {
	for sub, c := range map[string]struct{ vector, code string }{
		"envelope":    {"봉투 모르는 필드", codeMalformedEnvelope},
		"payload":     {"payload 모르는 필드", codeMalformedPayload},
		"attachments": {"attachments 모르는 필드", codeMalformedPayload},
	} {
		t.Run(sub, func(t *testing.T) {
			wantVerifyError(t, verifyVector(t, c.vector), VerifyError{Code: c.code})
		})
	}
}

func TestVerify_EnvelopeSizeBoundary(t *testing.T) {
	env := findVector(t, "정상 1명").Envelope
	v := testVerifier(t)
	pad := func(n int) []byte { return []byte(env + strings.Repeat(" ", n-len(env))) }
	if _, err := v.Verify(pad(16384), verifyAt); err != nil {
		t.Fatal(err)
	}
	_, err := v.Verify(pad(16385), verifyAt)
	wantVerifyError(t, err, VerifyError{Code: codeTooLarge})
}

func TestVerify_RejectsDuplicateAndCaseVariantKeys(t *testing.T) {
	v := testVerifier(t)
	env := findVector(t, "정상 1명").Envelope
	for name, bad := range map[string]string{
		"중복":    strings.Replace(env, `{"v":2,`, `{"v":2,"v":2,`, 1),
		"대소문자":  strings.Replace(env, `"sig"`, `"Sig"`, 1),
		"뒤 바이트": env + "{}",
	} {
		t.Run("envelope "+name, func(t *testing.T) {
			_, err := v.Verify([]byte(bad), verifyAt)
			wantVerifyError(t, err, VerifyError{Code: codeMalformedEnvelope})
		})
	}
	a := basePayload(t, "정상 1명")
	for name, bad := range map[string]string{
		"중복":      strings.Replace(a, `{`, `{"action":"create_issue",`, 1),
		"대소문자":    strings.Replace(a, `"action"`, `"Action"`, 1),
		"대소문자 추가": strings.Replace(a, `{`, `{"Action":"x",`, 1),
		"뒤 바이트":   a + "{}",
		"-0 시각":   strings.Replace(a, `"approved_at":1800000000`, `"approved_at":-0`, 1),
		"소수 시각":   strings.Replace(a, `"approved_at":1800000000`, `"approved_at":1800000000.0`, 1),
	} {
		t.Run("payload "+name, func(t *testing.T) {
			_, err := v.Verify(signRaw(t, bad), verifyAt)
			wantVerifyError(t, err, VerifyError{Code: codeMalformedPayload})
		})
	}
}

// mutations는 객체의 필드마다 누락과 null인 사본을 만든다.
func mutations(t *testing.T, object string) map[string]string {
	t.Helper()
	var fields map[string]jsontext.Value
	if err := json.Unmarshal([]byte(object), &fields); err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for name := range fields {
		for kind, value := range map[string]jsontext.Value{"누락": nil, "null": jsontext.Value("null")} {
			m := maps.Clone(fields)
			if value == nil {
				delete(m, name)
			} else {
				m[name] = value
			}
			raw, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			out[name+" "+kind] = string(raw)
		}
	}
	return out
}

func TestVerify_RejectsMissingAndNullField(t *testing.T) {
	v := testVerifier(t)
	check := func(name string, env []byte, code string) {
		t.Run(name, func(t *testing.T) {
			_, err := v.Verify(env, verifyAt)
			wantVerifyError(t, err, VerifyError{Code: code})
		})
	}
	payload := mutations(t, basePayload(t, "정상 1명"))
	if len(payload) != 2*15 {
		t.Fatalf("payload 필드 %d개", len(payload)/2)
	}
	for name, bad := range payload {
		check("payload "+name, signRaw(t, bad), codeMalformedPayload)
	}
	for name, bad := range mutations(t, findVector(t, "정상 1명").Envelope) {
		check("envelope "+name, []byte(bad), codeMalformedEnvelope)
	}
	b := basePayload(t, "정책 승인과 첨부")
	start := strings.Index(b, `"attachments":[`) + len(`"attachments":[`)
	end := start + strings.Index(b[start:], "]")
	element := b[start:end]
	for name, bad := range mutations(t, element) {
		check("attachment "+name, signRaw(t, b[:start]+bad+b[end:]), codeMalformedPayload)
	}
	a := basePayload(t, "정상 1명")
	check("attachments 원소 null", signRaw(t, strings.Replace(a, `"attachments":[]`, `"attachments":[null]`, 1)), codeMalformedPayload)
	check("approvers 원소 null", signRaw(t, strings.Replace(a, `["alice"]`, `[null]`, 1)), codeMalformedPayload)
}

func TestVerify_DoesNotParsePayloadBeforeSignature(t *testing.T) {
	wantVerifyError(t, verifyVector(t, "해석 불가 payload와 위조 서명"), VerifyError{Code: codeBadSignature})
}

func TestVerify_EnvelopeCodes(t *testing.T) {
	env := findVector(t, "정상 1명").Envelope
	w, _ := openVector(t, findVector(t, "정상 1명"))
	cases := map[string]struct{ old, new, code string }{
		"모르는 키":             {testKeyID, "other", codeUnknownKey},
		"음수 버전":             {`"v":2`, `"v":-1`, codeMalformedEnvelope},
		"sig 짧음":            {w.Sig, w.Sig[:84], codeMalformedSignature},
		"sig 패딩":            {w.Sig, w.Sig + "==", codeMalformedSignature},
		"sig 줄바꿈":           {w.Sig, w.Sig[:4] + `\n` + w.Sig[4:], codeMalformedSignature},
		"payload base64 아님": {w.Payload, w.Payload + "!", codeMalformedEnvelope},
		"payload 줄바꿈":       {w.Payload, w.Payload[:4] + `\r` + w.Payload[4:], codeMalformedEnvelope},
	}
	v := testVerifier(t)
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := v.Verify([]byte(strings.Replace(env, c.old, c.new, 1)), verifyAt)
			wantVerifyError(t, err, VerifyError{Code: c.code})
		})
	}
}

func TestVerify_TimeBoundaries(t *testing.T) {
	env := []byte(findVector(t, "정상 1명").Envelope) // approved_at 1800000000, expires_at 1800003600
	v := testVerifier(t)
	for _, at := range []int64{1800000000 - 60, 1800003599} {
		if _, err := v.Verify(env, time.Unix(at, 0)); err != nil {
			t.Fatalf("%d: %v", at, err)
		}
	}
	_, err := v.Verify(env, time.Unix(1800000000-61, 0))
	wantVerifyError(t, err, VerifyError{Code: codeNotYetValid})
	_, err = v.Verify(env, time.Unix(1800003600, 0))
	wantVerifyError(t, err, VerifyError{Code: codeExpired})
}

func TestNewVerifier_RejectsBadConfig(t *testing.T) {
	pub := base64.RawURLEncoding.EncodeToString(mustHex(t, testPubHex))
	for name, mutate := range map[string]func(*VerifierConfig){
		"키 없음":           func(c *VerifierConfig) { c.Keys = nil },
		"key_id 형식":      func(c *VerifierConfig) { c.Keys = map[string]string{"a b": pub} },
		"공개 키 31바이트":     func(c *VerifierConfig) { c.Keys = map[string]string{"k": pub[:42]} },
		"공개 키 패딩":        func(c *VerifierConfig) { c.Keys = map[string]string{"k": pub + "="} },
		"MinApprovers 0": func(c *VerifierConfig) { c.MinApprovers = 0 },
		"MaxTTL 1초 미만":   func(c *VerifierConfig) { c.MaxTTL = time.Millisecond },
		"음수 ClockSkew":   func(c *VerifierConfig) { c.ClockSkew = -time.Second },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := VerifierConfig{Keys: map[string]string{"k": pub}, MinApprovers: 1, MaxTTL: time.Second}
			mutate(&cfg)
			if v, err := NewVerifier(cfg); !errors.Is(err, ErrBadVerifierConfig) || v != nil {
				t.Fatalf("%v", err)
			}
		})
	}
}
