package signature

import (
	"errors"
	"strings"
	"testing"
)

func validPayload() Payload {
	return Payload{
		ProposalID: "prop-0001", Action: "create_issue", Target: "bot-loop/bot-guard", Reason: "vector",
		Approvers: []string{"alice"}, ApprovedAt: 1800000000, ExpiresAt: 1800003600,
		Nonce:       "00112233445566778899aabbccddeeff",
		TraceParent: "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
	}
}

func TestSign_RejectsInvalidPayload(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Payload)
	}{
		{"proposal_id 빈 값", func(p *Payload) { p.ProposalID = "" }},
		{"proposal_id 129바이트", func(p *Payload) { p.ProposalID = strings.Repeat("a", 129) }},
		{"proposal_id 제어 문자", func(p *Payload) { p.ProposalID = "a\nb" }},
		{"action 대문자", func(p *Payload) { p.Action = "Create Issue" }},
		{"action 65자", func(p *Payload) { p.Action = "a" + strings.Repeat("b", 64) }},
		{"target 빈 값", func(p *Payload) { p.Target = "" }},
		{"target 1025바이트", func(p *Payload) { p.Target = strings.Repeat("a", 1025) }},
		{"target UTF-8 아님", func(p *Payload) { p.Target = "a\xffb" }},
		{"reason 4097바이트", func(p *Payload) { p.Reason = strings.Repeat("a", 4097) }},
		{"bound_sha 대문자", func(p *Payload) { p.BoundSHA = strings.Repeat("A", 40) }},
		{"bound_sha 41자", func(p *Payload) { p.BoundSHA = strings.Repeat("a", 41) }},
		{"승인자 없음", func(p *Payload) { p.Approvers = nil }},
		{"승인자 17명", func(p *Payload) {
			p.Approvers = nil
			for i := 0; i < 17; i++ {
				p.Approvers = append(p.Approvers, strings.Repeat("a", i+1))
			}
		}},
		{"승인자 중복", func(p *Payload) { p.Approvers = []string{"a", "a"} }},
		{"승인자 빈 이름", func(p *Payload) { p.Approvers = []string{""} }},
		{"approved_at 0", func(p *Payload) { p.ApprovedAt = 0 }},
		{"expires_at 같음", func(p *Payload) { p.ExpiresAt = p.ApprovedAt }},
		{"expires_at 너무 김", func(p *Payload) { p.ExpiresAt = p.ApprovedAt + 86401 }},
		{"nonce 31자", func(p *Payload) { p.Nonce = p.Nonce[:31] }},
		{"nonce 대문자", func(p *Payload) { p.Nonce = strings.ToUpper(p.Nonce) }},
		{"traceparent 형식", func(p *Payload) { p.TraceParent = "00-abc" }},
	}
	s := testSigner(t)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := validPayload()
			c.mutate(&p)
			env, err := s.Sign(p)
			if !errors.Is(err, ErrInvalidPayload) || env != nil {
				t.Fatalf("서명이 나가거나 오류 종류가 다름: %v %s", err, env)
			}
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
	if _, err := s.Sign(p); err != nil {
		t.Fatal(err)
	}
}

func TestMarshal_NoHTMLEscape(t *testing.T) {
	p := validPayload()
	p.Reason = "a<b>&c"
	raw, err := p.marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"reason":"a<b>&c"`) || strings.HasSuffix(string(raw), "\n") {
		t.Fatalf("직렬화 형태가 다름: %s", raw)
	}
}
