package approval

import (
	"errors"
	"strings"
	"testing"
	"time"
)

var (
	cardA = strings.Repeat("ab", 32)
	cardB = strings.Repeat("cd", 32)
)

type stubIssuer struct{}

func (stubIssuer) Issue(Record, time.Time) ([]byte, error) { return []byte("doc"), nil }

func cardGate(t *testing.T, issuer Issuer) (*Gate, *fakeRecorder) {
	t.Helper()
	rec := &fakeRecorder{}
	g := New(nil, func() time.Time { return t0 }).WithRecorder(rec)
	if issuer != nil {
		g.WithIssuer(issuer)
	}
	g.Register("block_ip", Handler{Approvers: func(string) bool { return true }})
	return g, rec
}

func cardProposal(hash string) Proposal {
	return Proposal{
		ID: "p1", Action: "block_ip", Target: "203.0.113.10", RequestedBy: "dev",
		ExpiresAt: t0.Add(time.Hour), Required: 2, TraceParent: testTrace, CardSHA256: hash,
	}
}

func TestApproveCard_RejectsOtherCard(t *testing.T) {
	g, rec := cardGate(t, stubIssuer{})
	if err := g.Propose(ctx, cardProposal(cardA)); err != nil {
		t.Fatal(err)
	}
	if res, err := g.ApproveCard(ctx, "p1", "lead-a", "", cardA); err != nil || res.Approvals != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	res, err := g.ApproveCard(ctx, "p1", "lead-b", "", cardB)
	if !errors.Is(err, ErrCardMismatch) || res.Approvals != 1 || res.Envelope != "" {
		t.Fatalf("다른 카드의 승인을 받음: %+v %v", res, err)
	}
	wantKinds(t, rec, EventProposed, EventApproval, EventRefused)
	if stored, err := g.store.Get(ctx, "p1"); err != nil || len(stored.Approvers) != 1 || stored.Claimed {
		t.Fatalf("%+v %v", stored, err)
	}
	// 제안은 살아 있어 맞는 카드로 이어서 승인한다.
	if res, err = g.ApproveCard(ctx, "p1", "lead-b", "", cardA); err != nil || res.Envelope != "doc" {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestApprove_RefusesProposalWithCard(t *testing.T) {
	g, _ := cardGate(t, nil)
	if err := g.Propose(ctx, cardProposal(cardA)); err != nil {
		t.Fatal(err)
	}
	if res, err := g.Approve(ctx, "p1", "lead-a", ""); !errors.Is(err, ErrCardMismatch) || res.Approvals != 0 {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestPropose_RequiresCardWithIssuer(t *testing.T) {
	for name, hash := range map[string]string{
		"없음": "", "63자": cardA[1:], "65자": cardA + "a", "대문자": strings.ToUpper(cardA),
	} {
		g, rec := cardGate(t, stubIssuer{})
		if err := g.Propose(ctx, cardProposal(hash)); !errors.Is(err, ErrInvalidProposal) {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := g.store.Get(ctx, "p1"); !errors.Is(err, ErrUnknownProposal) {
			t.Errorf("%s: 거부한 제안이 남음", name)
		}
		wantKinds(t, rec)
	}
}
