package approval

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

type roleFunc func(p Proposal, approver string) error

func (f roleFunc) CheckApprover(_ context.Context, p Proposal, approver string) error {
	return f(p, approver)
}

// roleGate는 Roles를 단 핸들러 하나로 제안 p1을 접수한다. Approvers는 모두 거부하거나 모두 허용하게 바꿔 끼운다.
func roleGate(t *testing.T, roles RoleChecker, approvers func(string) bool) (*Gate, *fakeRecorder, *int) {
	t.Helper()
	c := &clock{t: t0}
	rec := &fakeRecorder{}
	runs := 0
	g := New(nil, c.now).WithRecorder(rec)
	g.Register("block_ip", Handler{
		Roles: roles, Approvers: approvers,
		Run: func(context.Context, string) error { runs++; return nil },
	})
	if err := g.Propose(ctx, Proposal{
		ID: "p1", Action: "block_ip", Target: "203.0.113.10", RequestedBy: "dev",
		ExpiresAt: t0.Add(1e12), TraceParent: testTrace,
	}); err != nil {
		t.Fatal(err)
	}
	return g, rec, &runs
}

func wantRefused(t *testing.T, rec *fakeRecorder, code string) {
	t.Helper()
	e := rec.events[len(rec.events)-1]
	if e.Kind != EventRefused || RefusalCode(e.Err) != code {
		t.Fatalf("사건 %s 코드 %s, 원하는 값 %s", e.Kind, RefusalCode(e.Err), code)
	}
}

func TestApprove_RoleCheckerDecides(t *testing.T) {
	roles := roleFunc(func(p Proposal, approver string) error {
		if p.ID == "p1" && approver == "lead-a" {
			return nil
		}
		return ErrNotAllowed
	})
	g, rec, runs := roleGate(t, roles, func(string) bool { return true })
	if _, err := g.Approve(ctx, "p1", "lead-b", ""); !errors.Is(err, ErrNotAllowed) || errors.Is(err, ErrRoleUnavailable) {
		t.Fatalf("권한 없는 승인자: %v", err)
	}
	wantRefused(t, rec, "not_allowed")
	if res, err := g.Approve(ctx, "p1", "lead-a", ""); err != nil || !res.Executed || *runs != 1 {
		t.Fatalf("%+v %v runs=%d", res, err, *runs)
	}
}

func TestApprove_RoleCheckerDownRefuses(t *testing.T) {
	down := fmt.Errorf("권한 API 시간 초과")
	g, rec, runs := roleGate(t, roleFunc(func(Proposal, string) error { return down }), func(string) bool { return true })
	_, err := g.Approve(ctx, "p1", "lead-a", "")
	if !errors.Is(err, ErrRoleUnavailable) || !errors.Is(err, down) {
		t.Fatalf("오류: %v", err)
	}
	wantRefused(t, rec, "role_unavailable")
	got, err := g.store.Get(ctx, "p1")
	if err != nil || len(got.Approvers) != 0 || got.Claimed || *runs != 0 {
		t.Fatalf("상태 %+v %v runs=%d", got, err, *runs)
	}
}

func TestReject_RoleCheckerDownRefuses(t *testing.T) {
	g, rec, _ := roleGate(t, roleFunc(func(Proposal, string) error { return errors.New("down") }), func(string) bool { return true })
	if err := g.Reject(ctx, "p1", "lead-a"); !errors.Is(err, ErrRoleUnavailable) {
		t.Fatalf("오류: %v", err)
	}
	wantRefused(t, rec, "role_unavailable")
	got, err := g.store.Get(ctx, "p1")
	if err != nil || got.Rejected {
		t.Fatalf("상태 %+v %v", got, err)
	}
}

func TestAuthorize_WithoutRolesOrApprovers(t *testing.T) {
	g, _, _ := roleGate(t, nil, nil)
	if _, err := g.Approve(ctx, "p1", "lead-a", ""); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("승인: %v", err)
	}
	if err := g.Reject(ctx, "p1", "lead-a"); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("거절: %v", err)
	}
}
