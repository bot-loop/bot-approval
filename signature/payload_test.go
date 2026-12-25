package signature

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func validPayload() Payload {
	return Payload{
		ProposalID: "prop-0001", Action: "create_issue", Target: "bot-loop/bot-guard", Reason: "vector",
		Approvers: []string{"alice"}, ApprovedAt: 1800000000, ExpiresAt: 1800003600,
		Nonce:             "00112233445566778899aabbccddeeff",
		TraceParent:       "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
		ActionTypeVersion: typeVersion,
		CardTemplate:      CardTemplate, CardSHA256: strings.Repeat("ab", 32),
	}
}

func TestSign_RejectsInvalidPayload(t *testing.T) {
	cases := []struct {
		name, field, reason string
		mutate              func(*Payload)
	}{
		{"proposal_id 빈 값", "proposal_id", "length_or_control", func(p *Payload) { p.ProposalID = "" }},
		{"proposal_id 129바이트", "proposal_id", "length_or_control", func(p *Payload) { p.ProposalID = strings.Repeat("a", 129) }},
		{"proposal_id 제어 문자", "proposal_id", "length_or_control", func(p *Payload) { p.ProposalID = "a\nb" }},
		{"action 대문자", "action", "format", func(p *Payload) { p.Action = "Create Issue" }},
		{"action 65자", "action", "format", func(p *Payload) { p.Action = "a" + strings.Repeat("b", 64) }},
		{"target 빈 값", "target", "length_or_control", func(p *Payload) { p.Target = "" }},
		{"target 1025바이트", "target", "length_or_control", func(p *Payload) { p.Target = strings.Repeat("a", 1025) }},
		{"target UTF-8 아님", "target", "length_or_control", func(p *Payload) { p.Target = "a\xffb" }},
		{"reason 4097바이트", "reason", "length", func(p *Payload) { p.Reason = strings.Repeat("a", 4097) }},
		{"bound_sha 대문자", "bound_sha", "format", func(p *Payload) { p.BoundSHA = strings.Repeat("A", 40) }},
		{"bound_sha 41자", "bound_sha", "format", func(p *Payload) { p.BoundSHA = strings.Repeat("a", 41) }},
		{"승인자 없음", "approvers", "count", func(p *Payload) { p.Approvers = nil }},
		{"승인자 17명", "approvers", "count", func(p *Payload) {
			p.Approvers = nil
			for i := 0; i < 17; i++ {
				p.Approvers = append(p.Approvers, strings.Repeat("a", i+1))
			}
		}},
		{"승인자 중복", "approvers", "duplicate", func(p *Payload) { p.Approvers = []string{"a", "a"} }},
		{"승인자 빈 이름", "approvers", "length_or_control", func(p *Payload) { p.Approvers = []string{""} }},
		{"승인자 129바이트", "approvers", "length_or_control", func(p *Payload) { p.Approvers = []string{strings.Repeat("a", 129)} }},
		{"승인자 제어 문자", "approvers", "length_or_control", func(p *Payload) { p.Approvers = []string{"a\nb"} }},
		{"승인자 UTF-8 아님", "approvers", "length_or_control", func(p *Payload) { p.Approvers = []string{"a\xffb"} }},
		{"승인자 쉼표", "approvers", "comma", func(p *Payload) { p.Approvers = []string{"person:kim,lee"} }},
		{"둘째 승인자 쉼표", "approvers", "comma", func(p *Payload) { p.Approvers = []string{"alice", "kim,lee"} }},
		{"승인자 중복보다 쉼표가 먼저", "approvers", "comma", func(p *Payload) { p.Approvers = []string{"a", "a", "kim,lee"} }},
		{"approved_at 0", "approved_at", "not_positive", func(p *Payload) { p.ApprovedAt = 0 }},
		{"expires_at 같음", "expires_at", "not_after_approved_at", func(p *Payload) { p.ExpiresAt = p.ApprovedAt }},
		{"expires_at 너무 김", "expires_at", "exceeds_max_ttl", func(p *Payload) { p.ExpiresAt = p.ApprovedAt + 86401 }},
		{"nonce 31자", "nonce", "format", func(p *Payload) { p.Nonce = p.Nonce[:31] }},
		{"nonce 대문자", "nonce", "format", func(p *Payload) { p.Nonce = strings.ToUpper(p.Nonce) }},
		{"traceparent 형식", "traceparent", "format", func(p *Payload) { p.TraceParent = "00-abc" }},
		{"버전 빈 값", "action_type_version", "format", func(p *Payload) { p.ActionTypeVersion = "" }},
		{"버전 15자", "action_type_version", "format", func(p *Payload) { p.ActionTypeVersion = typeVersion[:15] }},
		{"버전 대문자", "action_type_version", "format", func(p *Payload) { p.ActionTypeVersion = "0123456789ABCDEF" }},
		{"params 33개", "params", "count", func(p *Payload) { p.Params = manyParams(33) }},
		{"params 이름 대문자", "params", "name", func(p *Payload) { p.Params = Params{IntParam("A", 1)} }},
		{"params 영값", "params", "name", func(p *Payload) { p.Params = Params{{}} }},
		{"params 중복", "params", "duplicate", func(p *Payload) { p.Params = Params{IntParam("a", 1), StringParam("a", "")} }},
		{"params 문자열 8193바이트", "params", "length", func(p *Payload) { p.Params = Params{StringParam("a", strings.Repeat("x", 8193))} }},
		{"params UTF-8 아님", "params", "length", func(p *Payload) { p.Params = Params{StringParam("a", "a\xffb")} }},
		{"params 정수 상한 밖", "params", "int_range", func(p *Payload) { p.Params = Params{IntParam("a", 1<<53)} }},
		{"card_template 2", "card_template", "unsupported", func(p *Payload) { p.CardTemplate = 2 }},
		{"card_sha256 없음", "card_sha256", "format", func(p *Payload) { p.CardSHA256 = "" }},
		{"card_sha256 대문자", "card_sha256", "format", func(p *Payload) { p.CardSHA256 = strings.Repeat("AB", 32) }},
		{"params 정수 하한 밖", "params", "int_range", func(p *Payload) { p.Params = Params{IntParam("a", -(1 << 53))} }},
		{"첨부 9개", "attachments", "count", func(p *Payload) { p.Attachments = manyAttachments(9) }},
		{"첨부 이름에 경로", "attachments", "name", func(p *Payload) { p.Attachments = manyAttachments(1); p.Attachments[0].Name = "a/b" }},
		{"첨부 이름 점 시작", "attachments", "name", func(p *Payload) { p.Attachments = manyAttachments(1); p.Attachments[0].Name = ".env" }},
		{"첨부 이름 중복", "attachments", "duplicate", func(p *Payload) { p.Attachments = append(manyAttachments(1), manyAttachments(1)...) }},
		{"첨부 sha256 대문자", "attachments", "sha256", func(p *Payload) {
			p.Attachments = manyAttachments(1)
			p.Attachments[0].SHA256 = strings.Repeat("A", 64)
		}},
		{"첨부 크기 0", "attachments", "size", func(p *Payload) { p.Attachments = manyAttachments(1); p.Attachments[0].Size = 0 }},
		{"첨부 크기 상한 밖", "attachments", "size", func(p *Payload) { p.Attachments = manyAttachments(1); p.Attachments[0].Size = 1<<20 + 1 }},
		{"정책 승인 두 명", "approvers", "policy", func(p *Payload) {
			p.Action = policyAction
			p.Approvers = []string{PolicyApprover(policyAction, typeVersion), "alice"}
		}},
		{"정책 승인 금지 액션", "approvers", "policy", func(p *Payload) { p.Approvers = []string{PolicyApprover(p.Action, typeVersion)} }},
		{"정책 승인 버전 불일치", "approvers", "policy", func(p *Payload) {
			p.Action = policyAction
			p.Approvers = []string{PolicyApprover(policyAction, "fedcba9876543210")}
		}},
	}
	s := testSigner(t)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := validPayload()
			c.mutate(&p)
			env, err := s.Sign(p)
			if !errors.Is(err, ErrInvalidPayload) || env != nil || !strings.HasSuffix(err.Error(), c.field+" "+c.reason) {
				t.Fatalf("서명이 나가거나 오류 종류가 다름: %v %s", err, env)
			}
			// 검증기도 같은 위반으로 거부한다. JSON으로 쓸 수 없는 값(UTF-8 아님, 중복 키)은 제외한다.
			raw, err := p.marshal()
			if err != nil {
				return
			}
			signed, err := s.signBytes(raw)
			if err != nil {
				t.Fatal(err)
			}
			_, err = testVerifier(t).Verify(signed, time.Unix(1800000010, 0))
			wantVerifyError(t, err, VerifyError{Code: codeInvalidField, Field: c.field, Reason: c.reason})
		})
	}
}

func TestSign_AcceptsBoundaries(t *testing.T) {
	s := testSigner(t)
	p := validPayload()
	p.ExpiresAt = p.ApprovedAt + 86400 // max_ttl 경계
	p.BoundSHA = strings.Repeat("a", 64)
	p.TraceParent = ""
	p.Reason = ""
	p.Params = manyParams(32)
	p.Params[0] = IntParam("max", 1<<53-1)
	p.Params[1] = IntParam("min", -(1<<53 - 1))
	p.Attachments = manyAttachments(8)
	p.Attachments[0].Size = 1 << 20
	if _, err := s.Sign(p); err != nil {
		t.Fatal(err)
	}
	p = validPayload()
	p.Approvers = []string{strings.Repeat("a", 128), "person:김 이"}
	if _, err := s.Sign(p); err != nil {
		t.Fatal(err)
	}
	p = validPayload()
	p.Params = Params{StringParam("a", strings.Repeat("x", 8192))}
	if _, err := s.Sign(p); err != nil {
		t.Fatal(err)
	}
}

func TestSign_RejectsOversizedEnvelope(t *testing.T) {
	p := validPayload()
	p.Reason = strings.Repeat("a", 4096)
	p.Params = Params{StringParam("body", strings.Repeat("a", 8192))}
	env, err := testSigner(t).Sign(p)
	if !errors.Is(err, ErrEnvelopeTooLarge) || env != nil {
		t.Fatalf("상한을 넘는 봉투가 나감: %v %d바이트", err, len(env))
	}
}

// 정확히 16384바이트인 봉투는 나간다. base64 길이 단위를 key_id 길이로 맞춘다.
func TestSign_AcceptsExactEnvelopeLimit(t *testing.T) {
	for keyLen := 1; keyLen <= 4; keyLen++ {
		s := testSigner(t, func(c *Config) { c.KeyID = strings.Repeat("k", keyLen) })
		for n := 7000; n <= 8192; n++ {
			p := validPayload()
			p.Reason = strings.Repeat("a", 4096)
			p.Params = Params{StringParam("body", strings.Repeat("a", n))}
			env, err := s.Sign(p)
			if err != nil {
				if !errors.Is(err, ErrEnvelopeTooLarge) {
					t.Fatal(err)
				}
				break
			}
			if len(env) == MaxEnvelopeBytes {
				return
			}
		}
	}
	t.Fatal("16384바이트 봉투를 만들지 못함")
}

func TestMarshal_NoHTMLEscape(t *testing.T) {
	p := validPayload()
	p.Reason = "a<b>&c"
	raw, err := p.marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"reason":"a<b>&c"`) || !strings.HasSuffix(string(raw), `"params":{},"attachments":[],"card_template":1,"card_sha256":"abababababababababababababababababababababababababababababababab"}`) {
		t.Fatalf("직렬화 형태가 다름: %s", raw)
	}
}

func manyParams(n int) Params {
	ps := make(Params, n)
	for i := range ps {
		ps[i] = IntParam(fmt.Sprintf("p%d", i), int64(i))
	}
	return ps
}

func manyAttachments(n int) []Attachment {
	as := make([]Attachment, n)
	for i := range as {
		as[i] = Attachment{Name: fmt.Sprintf("a%d.json", i), SHA256: strings.Repeat("a", 64), Size: 2}
	}
	return as
}
