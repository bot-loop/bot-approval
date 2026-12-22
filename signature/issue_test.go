package signature

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bot-loop/bot-approval/approval"
)

var t0 = time.Date(2027, 1, 15, 9, 0, 0, 0, time.UTC)

const (
	sha     = "0123456789abcdef0123456789abcdef01234567"
	tparent = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"
)

func record(mutate ...func(*approval.Record)) approval.Record {
	r := approval.Record{
		Proposal: approval.Proposal{
			ID: "p1", Action: "block_ip", Target: "203.0.113.10", Reason: "rate", RequestedBy: "dev",
			BoundSHA: sha, ExpiresAt: t0.Add(time.Hour), Required: 2, TraceParent: tparent,
		},
		Approvers: []string{"lead-a", "lead-b"},
		Claimed:   true,
	}
	for _, m := range mutate {
		m(&r)
	}
	r.Proposal.CardSHA256 = cardHash(r.Proposal)
	return r
}

// cardHash는 testDetail과 testDefs로 만든 카드의 해시다. testing.TB가 없는 곳에서 부르므로 실패는 panic이다.
func cardHash(p approval.Proposal) string {
	def := ActionDef{
		Action: p.Action, Version: typeVersion, Description: "시험 동작", Risk: "high", RevertKind: "expiry",
		Params: []ParamDef{{Name: "cidr", Type: "cidr"}, {Name: "ttl", Type: "duration"}},
	}
	d := testDetail()
	c, err := NewCard(def, CardInput{
		Target: p.Target, BoundSHA: p.BoundSHA, Reason: p.Reason, Params: d.Params, Attachments: d.Attachments,
	})
	if err != nil {
		panic(err)
	}
	sum, err := c.SHA256()
	if err != nil {
		panic(err)
	}
	return sum
}

// 서명 금지 상태마다 한 건씩. 각 행은 Issue의 해당 가드를 지우면 실패해야 한다.
func TestIssue_RefusesUnsignableStates(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*approval.Record)
		now    time.Time
	}{
		{"거절됨", func(r *approval.Record) { r.Rejected, r.RejectedBy = true, "lead-a" }, t0},
		{"실행됨", func(r *approval.Record) { r.Finished = true }, t0},
		{"만료 정각", func(*approval.Record) {}, t0.Add(time.Hour)},
		{"만료 뒤", func(*approval.Record) {}, t0.Add(2 * time.Hour)},
		{"승인 부족", func(r *approval.Record) { r.Approvers = r.Approvers[:1] }, t0},
		{"승인 없음", func(r *approval.Record) { r.Approvers = nil }, t0},
	}
	s := testSigner(t)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			env, err := s.Issue(record(c.mutate), c.now)
			if !errors.Is(err, ErrNotApproved) || env != nil {
				t.Fatalf("서명이 나가거나 오류 종류가 다름: %v %s", err, env)
			}
		})
	}
}

func TestIssue_SignsApprovedProposal(t *testing.T) {
	s := testSigner(t, func(c *Config) { c.Random = bytes.NewReader(mustHex(t, "00112233445566778899aabbccddeeff")) })
	env, err := s.Issue(record(), t0.Add(10*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	p := decodeAndVerify(t, env)
	want := Payload{
		ProposalID: "p1", Action: "block_ip", Target: "203.0.113.10", Reason: "rate", BoundSHA: sha,
		Approvers: []string{"lead-a", "lead-b"}, ApprovedAt: t0.Add(10 * time.Second).Unix(), ExpiresAt: t0.Add(time.Hour).Unix(),
		Nonce: "00112233445566778899aabbccddeeff", TraceParent: tparent,
		ActionTypeVersion: typeVersion, Params: Params{StringParam("cidr", "203.0.113.10/32"), IntParam("ttl", 86400)},
		Attachments:  []Attachment{},
		CardTemplate: CardTemplate, CardSHA256: record().Proposal.CardSHA256,
	}
	if got, w := mustJSON(t, p), mustJSON(t, want); got != w {
		t.Fatalf("payload\n got: %s\nwant: %s", got, w)
	}
}

func TestIssue_CapsExpiryAtMaxTTL(t *testing.T) {
	s := testSigner(t, func(c *Config) { c.MaxTTL = 10 * time.Minute })
	env, err := s.Issue(record(), t0)
	if err != nil {
		t.Fatal(err)
	}
	if p := decodeAndVerify(t, env); p.ExpiresAt != t0.Add(10*time.Minute).Unix() {
		t.Fatalf("expires_at %d", p.ExpiresAt)
	}
}

func TestIssue_NonceFailureDoesNotSign(t *testing.T) {
	s := testSigner(t, func(c *Config) { c.Random = bytes.NewReader(nil) })
	if env, err := s.Issue(record(), t0); err == nil || env != nil {
		t.Fatalf("난수가 없는데 서명함: %v", err)
	}
}

func TestIssue_FreshNoncePerDocument(t *testing.T) {
	s := testSigner(t)
	a, _ := s.Issue(record(), t0)
	b, _ := s.Issue(record(), t0)
	if bytes.Equal(a, b) {
		t.Fatal("같은 nonce")
	}
}

func decodeAndVerify(t *testing.T, env []byte) Payload {
	t.Helper()
	var w wireEnvelope
	if err := json.Unmarshal(env, &w); err != nil {
		t.Fatal(err)
	}
	if w.V != Version || w.KeyID != testKeyID {
		t.Fatalf("봉투 머리: %+v", w)
	}
	payload, err := base64.RawURLEncoding.DecodeString(w.Payload)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(w.Sig)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(ed25519.PublicKey(mustHex(t, testPubHex)), append([]byte(Domain), payload...), sig) {
		t.Fatal("서명 검증 실패")
	}
	p, err := parsePayload(payload)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// countingIssuer는 서명기를 감싸 호출 횟수를 센다.
type countingIssuer struct {
	inner approval.Issuer
	calls atomic.Int32
}

func (c *countingIssuer) Issue(rec approval.Record, now time.Time) ([]byte, error) {
	c.calls.Add(1)
	return c.inner.Issue(rec, now)
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

var ctx = context.Background()

// propose와 click은 카드가 있는 제안을 접수하고 그 카드의 버튼을 누른다.
func propose(g *approval.Gate, p approval.Proposal) error {
	p.CardSHA256 = cardHash(p)
	return g.Propose(ctx, p)
}

func click(g *approval.Gate, p approval.Proposal, approver, currentSHA string) (approval.Result, error) {
	return g.ApproveCard(ctx, p.ID, approver, currentSHA, cardHash(p))
}

// gateProposal은 newGate가 접수한 제안이다.
var gateProposal = approval.Proposal{
	ID: "p1", Action: "block_ip", Target: "203.0.113.10", Reason: "rate", BoundSHA: sha,
}

func newGate(t *testing.T, required int) (*approval.Gate, *clock, *countingIssuer, *atomic.Int32) {
	t.Helper()
	c := &clock{t: t0}
	issuer := &countingIssuer{inner: testSigner(t)}
	var ran atomic.Int32
	g := approval.New(nil, c.now).WithIssuer(issuer)
	g.Register("block_ip", approval.Handler{
		Approvers: func(a string) bool { return strings.HasPrefix(a, "lead-") },
		Check: func(_ context.Context, target string) error {
			if target == "10.0.0.1" {
				return errors.New("사설 대역")
			}
			return nil
		},
		Run: func(context.Context, string) error { ran.Add(1); return nil },
	})
	if err := propose(g, approval.Proposal{
		ID: "p1", Action: "block_ip", Target: "203.0.113.10", Reason: "rate", RequestedBy: "dev",
		BoundSHA: sha, ExpiresAt: t0.Add(time.Hour), Required: required, TraceParent: tparent,
	}); err != nil {
		t.Fatal(err)
	}
	return g, c, issuer, &ran
}

func TestGate_SignsOnlyWhenApprovalCountIsMet(t *testing.T) {
	g, _, issuer, ran := newGate(t, 2)
	res, err := click(g, gateProposal, "lead-a", sha)
	if err != nil || res.Envelope != "" || issuer.calls.Load() != 0 {
		t.Fatalf("승인 수가 차기 전에 서명함: %+v %v calls=%d", res, err, issuer.calls.Load())
	}
	res, err = click(g, gateProposal, "lead-b", sha)
	if err != nil || res.Envelope == "" || res.Executed {
		t.Fatalf("승인 수가 찼는데 서명이 없거나 로컬 실행됨: %+v %v", res, err)
	}
	p := decodeAndVerify(t, []byte(res.Envelope))
	if p.ProposalID != "p1" || len(p.Approvers) != 2 || p.Approvers[0] != "lead-a" || p.Approvers[1] != "lead-b" {
		t.Fatalf("payload %+v", p)
	}
	if ran.Load() != 0 {
		t.Fatal("서명 모드에서 핸들러 Run이 불림")
	}
	// 이미 서명한 제안은 다시 서명하지 않는다.
	res, err = click(g, gateProposal, "lead-c", sha)
	if !errors.Is(err, approval.ErrAlreadyExecuted) || res.Envelope != "" || issuer.calls.Load() != 1 {
		t.Fatalf("두 번째 서명: %+v %v calls=%d", res, err, issuer.calls.Load())
	}
}

func TestGate_NoSignatureForRejected(t *testing.T) {
	g, _, issuer, _ := newGate(t, 1)
	if err := g.Reject(ctx, "p1", "lead-a"); err != nil {
		t.Fatal(err)
	}
	res, err := click(g, gateProposal, "lead-b", sha)
	if !errors.Is(err, approval.ErrRejected) || res.Envelope != "" || issuer.calls.Load() != 0 {
		t.Fatalf("거절된 제안에 서명: %+v %v calls=%d", res, err, issuer.calls.Load())
	}
}

func TestGate_NoSignatureForExpired(t *testing.T) {
	g, c, issuer, _ := newGate(t, 1)
	c.t = t0.Add(time.Hour)
	res, err := click(g, gateProposal, "lead-a", sha)
	if !errors.Is(err, approval.ErrExpired) || res.Envelope != "" || issuer.calls.Load() != 0 {
		t.Fatalf("만료된 제안에 서명: %+v %v calls=%d", res, err, issuer.calls.Load())
	}
}

func TestGate_NoSignatureForWrongSHA(t *testing.T) {
	g, _, issuer, _ := newGate(t, 1)
	res, err := click(g, gateProposal, "lead-a", "ffff")
	if !errors.Is(err, approval.ErrSHAMismatch) || res.Envelope != "" || issuer.calls.Load() != 0 {
		t.Fatalf("SHA가 다른데 서명: %+v %v", res, err)
	}
}

func TestGate_CheckFailureBlocksSignature(t *testing.T) {
	g, _, issuer, _ := newGate(t, 1)
	// 제안 대상이 바뀐 것처럼 Check가 거부하는 제안을 새로 만든다.
	p2 := approval.Proposal{
		ID: "p2", Action: "block_ip", Target: "10.0.0.1", RequestedBy: "dev", ExpiresAt: t0.Add(time.Hour), TraceParent: tparent,
	}
	if err := propose(g, p2); err != nil {
		t.Fatal(err)
	}
	res, err := click(g, p2, "lead-a", "")
	if !errors.Is(err, approval.ErrInvalidArguments) || res.Envelope != "" || issuer.calls.Load() != 0 {
		t.Fatalf("인자 검사 실패인데 서명: %+v %v", res, err)
	}
}

func TestGate_SignFailureIsReportedAndNotRetried(t *testing.T) {
	c := &clock{t: t0}
	g := approval.New(nil, c.now).WithIssuer(testSigner(t, func(cfg *Config) { cfg.Random = bytes.NewReader(nil) }))
	g.Register("block_ip", approval.Handler{Approvers: func(string) bool { return true }})
	p := approval.Proposal{
		ID: "p1", Action: "block_ip", Target: "203.0.113.10", RequestedBy: "dev", ExpiresAt: t0.Add(time.Hour),
	}
	if err := propose(g, p); err != nil {
		t.Fatal(err)
	}
	res, err := click(g, p, "lead-a", "")
	if !errors.Is(err, approval.ErrSignFailed) || res.Envelope != "" || res.Executed {
		t.Fatalf("서명 실패를 성공처럼 처리: %+v %v", res, err)
	}
	if _, err := click(g, p, "lead-b", ""); !errors.Is(err, approval.ErrAlreadyExecuted) {
		t.Fatalf("서명 실패 뒤 재시도가 열려 있음: %v", err)
	}
}

func TestIssue_RequiresActionDetail(t *testing.T) {
	cause := errors.New("정의 조회 실패")
	for name, source := range map[string]ActionSource{
		"nil": nil,
		"오류":  func(approval.Record) (ActionDetail, error) { return testDetail(), cause },
	} {
		t.Run(name, func(t *testing.T) {
			s := testSigner(t, func(c *Config) { c.Action = source })
			env, err := s.Issue(record(), t0)
			if !errors.Is(err, ErrNoActionDetail) || env != nil {
				t.Fatalf("Issue: %v %s", err, env)
			}
			if source != nil && !errors.Is(err, cause) {
				t.Fatalf("원인 오류를 잃음: %v", err)
			}
			env, err = s.IssuePolicy(policyRecord(), t0)
			if !errors.Is(err, ErrNoActionDetail) || env != nil {
				t.Fatalf("IssuePolicy: %v %s", err, env)
			}
		})
	}
}
