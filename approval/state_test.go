package approval_test

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bot-loop/bot-approval/approval"
	"github.com/bot-loop/bot-approval/approval/sqlitestore"
)

var (
	ctx  = context.Background()
	t0   = time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	card = strings.Repeat("ab", 32)
)

func content() approval.Proposal {
	return approval.Proposal{
		ID: "p1", Action: "block_ip", Target: "203.0.113.10", Reason: "rate", RequestedBy: "dev",
		BoundSHA: "abc", ExpiresAt: t0.Add(time.Hour), Required: 1, CardSHA256: card,
		TraceParent: "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
	}
}

// source는 시험 중에 내용을 바꾸거나 읽기를 실패시키는 제안 원본이다.
type source struct {
	p   approval.Proposal
	err error
}

func (s *source) Proposal(context.Context, string) (approval.Proposal, error) { return s.p, s.err }

func openStates(t *testing.T) *sqlitestore.Store {
	t.Helper()
	states, err := sqlitestore.Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = states.Close() })
	return states
}

type fixture struct {
	gate   *approval.Gate
	states approval.StateStore
	src    *source
	runs   atomic.Int32
	now    time.Time
}

// propose는 SQLite 상태 저장소와 source를 묶은 게이트에 p를 접수한다.
func propose(t *testing.T, p approval.Proposal) *fixture {
	t.Helper()
	f := &fixture{states: openStates(t), src: &source{p: p}, now: t0}
	store, err := approval.NewJoinedStore(f.states, f.src)
	if err != nil {
		t.Fatal(err)
	}
	f.gate = approval.New(store, func() time.Time { return f.now })
	f.gate.Register(p.Action, approval.Handler{
		Approvers: func(string) bool { return true },
		Run:       func(context.Context, string) error { f.runs.Add(1); return nil },
	})
	if err := f.gate.Propose(ctx, p); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) click(who string) (approval.Result, error) {
	return f.gate.ApproveCard(ctx, "p1", who, "abc", card)
}

// untouched는 승인, 선점, 거절, 실행이 하나도 없는지 본다.
func (f *fixture) untouched(t *testing.T) {
	t.Helper()
	s, err := f.states.Get(ctx, "p1")
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Approvers) != 0 || s.Claimed || s.Rejected || f.runs.Load() != 0 {
		t.Fatalf("상태 %+v, Run %d회", s, f.runs.Load())
	}
}

func TestContentSHA256_Golden(t *testing.T) {
	p := approval.Proposal{
		ID: "prop-0001", Action: "create_issue", Target: "bot-loop/bot-guard", Reason: "느린 엔드포인트 <b>",
		RequestedBy: "person:alice", TraceParent: "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
	}
	got, err := p.ContentSHA256()
	if err != nil {
		t.Fatal(err)
	}
	if want := "38cf31cbd0c51ef892237a314d3d07f57362cc7242322bfd4fd53075575dca10"; got != want {
		t.Fatalf("%s, 기대 %s", got, want)
	}
}

func TestJoinedStore_CreateRefusesInvalidUTF8(t *testing.T) {
	states := openStates(t)
	store, err := approval.NewJoinedStore(states, &source{})
	if err != nil {
		t.Fatal(err)
	}
	p := content()
	p.Reason = "\xff"
	if err := store.Create(ctx, p); !errors.Is(err, approval.ErrInvalidProposal) {
		t.Fatalf("UTF-8이 아닌 내용: %v", err)
	}
	if _, err := states.Get(ctx, "p1"); !errors.Is(err, approval.ErrUnknownProposal) {
		t.Fatalf("저장됨: %v", err)
	}
}

func TestNewJoinedStore_NeedsBoth(t *testing.T) {
	if _, err := approval.NewJoinedStore(nil, &source{}); err == nil {
		t.Error("상태 저장소 없이 만듦")
	}
	if _, err := approval.NewJoinedStore(openStates(t), nil); err == nil {
		t.Error("제안 원본 없이 만듦")
	}
}

func TestJoinedStore_RefusesChangedContent(t *testing.T) {
	for name, change := range map[string]func(*approval.Proposal){
		"ID":          func(p *approval.Proposal) { p.ID = "p2" },
		"Action":      func(p *approval.Proposal) { p.Action = "other" },
		"Target":      func(p *approval.Proposal) { p.Target = "198.51.100.7" },
		"Reason":      func(p *approval.Proposal) { p.Reason = "other" },
		"RequestedBy": func(p *approval.Proposal) { p.RequestedBy = "someone" },
		"BoundSHA":    func(p *approval.Proposal) { p.BoundSHA = "" },
		"TraceParent": func(p *approval.Proposal) { p.TraceParent = "" },
	} {
		t.Run(name, func(t *testing.T) {
			f := propose(t, content())
			change(&f.src.p)
			if _, err := f.click("lead-a"); !errors.Is(err, approval.ErrProposalChanged) {
				t.Fatalf("바뀐 내용: %v", err)
			}
			f.untouched(t)
		})
	}
}

func TestJoinedStore_SourceDownRefuses(t *testing.T) {
	f := propose(t, content())
	down := errors.New("503")
	f.src.err = down
	if _, err := f.click("lead-a"); !errors.Is(err, approval.ErrProposalUnavailable) || !errors.Is(err, down) {
		t.Fatalf("원본 무응답 승인: %v", err)
	}
	if err := f.gate.Reject(ctx, "p1", "lead-a"); !errors.Is(err, approval.ErrProposalUnavailable) {
		t.Fatalf("원본 무응답 거절: %v", err)
	}
	f.untouched(t)
	f.src.err = nil
	if res, err := f.click("lead-a"); err != nil || !res.Executed {
		t.Fatalf("다시 누름: %+v %v", res, err)
	}
}

func TestJoinedStore_KeepsStoredConditions(t *testing.T) {
	p := content()
	p.Required = 2
	f := propose(t, p)
	f.src.p.Required = 1
	f.src.p.ExpiresAt = p.ExpiresAt.Add(24 * time.Hour)
	f.src.p.CardSHA256 = strings.Repeat("cd", 32)
	if res, err := f.click("lead-a"); err != nil || res.Executed || res.Required != 2 {
		t.Fatalf("첫 승인: %+v %v", res, err)
	}
	f.now = p.ExpiresAt
	if _, err := f.click("lead-b"); !errors.Is(err, approval.ErrExpired) {
		t.Fatalf("원래 기한 뒤: %v", err)
	}
	if f.runs.Load() != 0 {
		t.Fatalf("Run %d회", f.runs.Load())
	}
}

var errCommit = errors.New("커밋 실패")

// claimedWithError는 AddApproval이 선점했다고 하면서 오류를 함께 돌려주는 저장소다.
type claimedWithError struct{ approval.Store }

func (claimedWithError) AddApproval(context.Context, string, string, time.Time) (int, bool, error) {
	return 1, true, errCommit
}

type countingIssuer struct{ n atomic.Int32 }

func (i *countingIssuer) Issue(approval.Record, time.Time) ([]byte, error) {
	i.n.Add(1)
	return []byte("doc"), nil
}

func TestApproveCard_StoreErrorRunsNothing(t *testing.T) {
	var runs atomic.Int32
	issuer := &countingIssuer{}
	for name, attach := range map[string]func(*approval.Gate){
		"handler": func(*approval.Gate) {},
		"issuer":  func(g *approval.Gate) { g.WithIssuer(issuer) },
	} {
		t.Run(name, func(t *testing.T) {
			g := approval.New(claimedWithError{approval.NewMemStore()}, func() time.Time { return t0 })
			g.Register("block_ip", approval.Handler{
				Approvers: func(string) bool { return true },
				Run:       func(context.Context, string) error { runs.Add(1); return nil },
			})
			attach(g)
			if err := g.Propose(ctx, content()); err != nil {
				t.Fatal(err)
			}
			res, err := g.ApproveCard(ctx, "p1", "lead-a", "abc", card)
			if !errors.Is(err, errCommit) || res.Executed || res.Envelope != "" {
				t.Fatalf("%+v %v", res, err)
			}
		})
	}
	if runs.Load() != 0 || issuer.n.Load() != 0 {
		t.Fatalf("Run %d회, Issue %d회", runs.Load(), issuer.n.Load())
	}
}
