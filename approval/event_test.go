package approval

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

const testTrace = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"

type fakeRecorder struct{ events []Event }

func (f *fakeRecorder) Record(_ context.Context, e Event) { f.events = append(f.events, e) }

func (f *fakeRecorder) kinds() []EventKind {
	out := make([]EventKind, len(f.events))
	for i, e := range f.events {
		out[i] = e.Kind
	}
	return out
}

func eventGate(t *testing.T, required int, run func(*clock) error) (*Gate, *clock, *fakeRecorder) {
	t.Helper()
	c := &clock{t: t0}
	rec := &fakeRecorder{}
	g := New(nil, c.now).WithRecorder(rec)
	allowed := map[string]bool{"lead-a": true, "lead-b": true, "dev": true}
	g.Register("block_ip", Handler{
		Approvers: func(a string) bool { return allowed[a] },
		Check: func(_ context.Context, target string) error {
			if target == "10.0.0.1" {
				return errors.New("사설 대역은 차단하지 않음")
			}
			return nil
		},
		Run: func(context.Context, string) error {
			if run != nil {
				return run(c)
			}
			return nil
		},
	})
	target := "203.0.113.10"
	if required < 0 {
		required, target = 1, "10.0.0.1"
	}
	if err := g.Propose(ctx, Proposal{
		ID: "p1", Action: "block_ip", Target: target, Reason: "rate", RequestedBy: "dev",
		BoundSHA: "abc", ExpiresAt: t0.Add(time.Hour), Required: required, TraceParent: testTrace,
	}); err != nil {
		t.Fatal(err)
	}
	return g, c, rec
}

func wantKinds(t *testing.T, rec *fakeRecorder, want ...EventKind) {
	t.Helper()
	got := rec.kinds()
	if len(got) != len(want) {
		t.Fatalf("사건 %v, 기대 %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("사건 %v, 기대 %v", got, want)
		}
	}
}

func TestEvents_OnePersonExecution(t *testing.T) {
	g, _, rec := eventGate(t, 1, nil)
	if _, err := g.Approve(ctx, "p1", "lead-a", "abc"); err != nil {
		t.Fatal(err)
	}
	wantKinds(t, rec, EventProposed, EventApproval, EventExecuted)
	if rec.events[0].Actor != "dev" || rec.events[2].Actor != "lead-a" || rec.events[2].Approvals != 1 {
		t.Fatalf("행위자·승인 수 틀림: %+v", rec.events)
	}
}

func TestEvents_TwoPersonExecution(t *testing.T) {
	g, _, rec := eventGate(t, 2, nil)
	for _, a := range []string{"lead-a", "lead-b"} {
		if _, err := g.Approve(ctx, "p1", a, "abc"); err != nil {
			t.Fatal(err)
		}
	}
	wantKinds(t, rec, EventProposed, EventApproval, EventApproval, EventExecuted)
	if rec.events[1].Approvals != 1 || rec.events[2].Approvals != 2 {
		t.Fatalf("승인 수 틀림: %+v", rec.events)
	}
}

func TestEvents_RunFailure(t *testing.T) {
	boom := errors.New("boom")
	g, _, rec := eventGate(t, 1, func(*clock) error { return boom })
	if _, err := g.Approve(ctx, "p1", "lead-a", "abc"); !errors.Is(err, boom) {
		t.Fatalf("Run 오류가 안 나옴: %v", err)
	}
	wantKinds(t, rec, EventProposed, EventApproval, EventFailed)
	if !errors.Is(rec.events[2].Err, boom) {
		t.Fatalf("Err에 Run 오류 없음: %v", rec.events[2].Err)
	}
}

func TestEvents_CheckFailure(t *testing.T) {
	g, _, rec := eventGate(t, -1, nil)
	if _, err := g.Approve(ctx, "p1", "lead-a", "abc"); !errors.Is(err, ErrInvalidArguments) {
		t.Fatalf("검사 오류가 안 나옴: %v", err)
	}
	wantKinds(t, rec, EventProposed, EventApproval, EventFailed)
	if !errors.Is(rec.events[2].Err, ErrInvalidArguments) {
		t.Fatalf("Err가 ErrInvalidArguments가 아님: %v", rec.events[2].Err)
	}
}

func TestEvents_SelfApproval(t *testing.T) {
	g, _, rec := eventGate(t, 1, nil)
	_, _ = g.Approve(ctx, "p1", "dev", "abc")
	wantKinds(t, rec, EventProposed, EventRefused)
	if !errors.Is(rec.events[1].Err, ErrSelfApproval) {
		t.Fatalf("Err: %v", rec.events[1].Err)
	}
}

func TestEvents_Expired(t *testing.T) {
	g, c, rec := eventGate(t, 1, nil)
	c.t = t0.Add(2 * time.Hour)
	_, _ = g.Approve(ctx, "p1", "lead-a", "abc")
	wantKinds(t, rec, EventProposed, EventRefused)
	if !errors.Is(rec.events[1].Err, ErrExpired) {
		t.Fatalf("Err: %v", rec.events[1].Err)
	}
}

func TestEvents_StoreRefusal(t *testing.T) {
	g, _, rec := eventGate(t, 2, nil)
	_, _ = g.Approve(ctx, "p1", "lead-a", "abc")
	_, _ = g.Approve(ctx, "p1", "lead-a", "abc")
	wantKinds(t, rec, EventProposed, EventApproval, EventRefused)
	if !errors.Is(rec.events[2].Err, ErrDuplicateClick) {
		t.Fatalf("Err: %v", rec.events[2].Err)
	}
}

func TestEvents_Reject(t *testing.T) {
	g, _, rec := eventGate(t, 1, nil)
	if err := g.Reject(ctx, "p1", "lead-a"); err != nil {
		t.Fatal(err)
	}
	wantKinds(t, rec, EventProposed, EventRejected)
	if rec.events[1].Actor != "lead-a" {
		t.Fatalf("Actor: %q", rec.events[1].Actor)
	}
}

func TestEvents_RejectNotAllowed(t *testing.T) {
	g, _, rec := eventGate(t, 1, nil)
	if err := g.Reject(ctx, "p1", "stranger"); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("거절 권한 검사 실패: %v", err)
	}
	wantKinds(t, rec, EventProposed, EventRefused)
	if !errors.Is(rec.events[1].Err, ErrNotAllowed) {
		t.Fatalf("Err: %v", rec.events[1].Err)
	}
}

func TestEvents_RejectAfterExecuted(t *testing.T) {
	g, _, rec := eventGate(t, 1, nil)
	_, _ = g.Approve(ctx, "p1", "lead-a", "abc")
	_ = g.Reject(ctx, "p1", "lead-b")
	wantKinds(t, rec, EventProposed, EventApproval, EventExecuted, EventRefused)
	if !errors.Is(rec.events[3].Err, ErrAlreadyExecuted) {
		t.Fatalf("Err: %v", rec.events[3].Err)
	}
}

func TestEvents_UnknownProposal(t *testing.T) {
	g, _, rec := eventGate(t, 1, nil)
	if _, err := g.Approve(ctx, "nope", "lead-a", "abc"); !errors.Is(err, ErrUnknownProposal) {
		t.Fatalf("err: %v", err)
	}
	if err := g.Reject(ctx, "nope", "lead-a"); !errors.Is(err, ErrUnknownProposal) {
		t.Fatalf("err: %v", err)
	}
	wantKinds(t, rec, EventProposed)
}

func TestEvents_ProposeFailure(t *testing.T) {
	g, _, rec := eventGate(t, 1, nil)
	err := g.Propose(ctx, Proposal{
		ID: "p1", Action: "block_ip", Target: "203.0.113.10", Reason: "rate", RequestedBy: "dev",
		ExpiresAt: t0.Add(time.Hour), TraceParent: testTrace,
	})
	if !errors.Is(err, ErrDuplicateProposal) {
		t.Fatalf("err: %v", err)
	}
	wantKinds(t, rec, EventProposed)
}

func TestEvents_TraceParentRequiredWithRecorder(t *testing.T) {
	g, _, rec := eventGate(t, 1, nil)
	err := g.Propose(ctx, Proposal{
		ID: "p2", Action: "block_ip", Target: "203.0.113.11", Reason: "rate", RequestedBy: "dev",
		ExpiresAt: t0.Add(time.Hour),
	})
	if !errors.Is(err, ErrInvalidProposal) {
		t.Fatalf("err: %v", err)
	}
	wantKinds(t, rec, EventProposed)
}

func TestEvents_NoRecorderKeepsOldBehavior(t *testing.T) {
	g, _, _ := setup(t, 1)
	err := g.Propose(ctx, Proposal{
		ID: "p2", Action: "block_ip", Target: "203.0.113.11", Reason: "rate", RequestedBy: "dev",
		ExpiresAt: t0.Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("기록기 없이 TraceParent 없는 제안이 거부됨: %v", err)
	}
}

func TestEvents_ExecutedDuration(t *testing.T) {
	g, _, rec := eventGate(t, 1, func(c *clock) error { c.t = c.t.Add(time.Second); return nil })
	if _, err := g.Approve(ctx, "p1", "lead-a", "abc"); err != nil {
		t.Fatal(err)
	}
	e := rec.events[2]
	if e.Kind != EventExecuted || e.End.Sub(e.Start) != time.Second {
		t.Fatalf("End-Start = %v, 종류 %s", e.End.Sub(e.Start), e.Kind)
	}
}

func TestEvents_ApproveAfterExecuted(t *testing.T) {
	g, _, rec := eventGate(t, 1, nil)
	_, _ = g.Approve(ctx, "p1", "lead-a", "abc")
	_, _ = g.Approve(ctx, "p1", "lead-b", "abc")
	wantKinds(t, rec, EventProposed, EventApproval, EventExecuted, EventRefused)
	if !errors.Is(rec.events[3].Err, ErrAlreadyExecuted) {
		t.Fatalf("Err: %v", rec.events[3].Err)
	}
}

// 기록에 남는 거부 코드는 botrecord에서 옮기기 전 값과 같아야 한다.
func TestRefusalCode_KeepsRecordValues(t *testing.T) {
	for err, want := range map[error]string{
		ErrSelfApproval: "self_approval", ErrNotAllowed: "not_allowed", ErrSHAMismatch: "sha_mismatch",
		ErrDuplicateClick: "duplicate_click", ErrAlreadyExecuted: "already_executed", ErrRejected: "rejected",
		ErrCardMismatch: "card_mismatch", ErrUnknownAction: "other",
		ErrRoleUnavailable: "role_unavailable", ErrExpired: "expired", ErrOwnerUnknown: "owner_unknown",
	} {
		if got := RefusalCode(fmt.Errorf("감쌈: %w", err)); got != want {
			t.Errorf("%v: %s, 원하는 값 %s", err, got, want)
		}
	}
}
