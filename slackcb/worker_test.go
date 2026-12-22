package slackcb

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bot-loop/bot-approval/approval"
)

var bg = context.Background()

type wenv struct {
	g    *approval.Gate
	runs int
}

func newWEnv(t *testing.T, boundSHA string) *wenv {
	t.Helper()
	e := &wenv{g: approval.New(nil, func() time.Time { return t0 })}
	e.g.Register("block_ip", approval.Handler{
		Approvers: func(a string) bool { return a != "" },
		Run:       func(context.Context, string) error { e.runs++; return nil },
	})
	if err := e.g.Propose(bg, approval.Proposal{
		ID: "p1", Action: "block_ip", Target: "203.0.113.10", RequestedBy: "dev", CardSHA256: testCard,
		BoundSHA: boundSHA, ExpiresAt: t0.Add(time.Hour), Required: 1,
	}); err != nil {
		t.Fatal(err)
	}
	return e
}

func job(d Decision, approver string) Job {
	return Job{Click: Click{ProposalID: "p1", CardSHA256: testCard, Decision: d}, Approver: approver, ReceivedAt: t0}
}

func TestWorker_Approve(t *testing.T) {
	e := newWEnv(t, "")
	reports := 0
	w := &Worker{Gate: e.g, Report: func(context.Context, Job, approval.Result, error) { reports++ }}
	res, err := w.Handle(bg, job(Approve, "lead"))
	if err != nil || !res.Executed || e.runs != 1 || reports != 1 {
		t.Fatalf("%+v %v runs=%d reports=%d", res, err, e.runs, reports)
	}
}

func TestWorker_SHAMismatch(t *testing.T) {
	e := newWEnv(t, "abc")
	w := &Worker{Gate: e.g, CurrentSHA: func(context.Context, string) (string, error) { return "def", nil }}
	if _, err := w.Handle(bg, job(Approve, "lead")); !errors.Is(err, approval.ErrSHAMismatch) || e.runs != 0 {
		t.Fatalf("%v runs=%d", err, e.runs)
	}
}

func TestWorker_SHAReadFails(t *testing.T) {
	e := newWEnv(t, "abc")
	boom := errors.New("boom")
	w := &Worker{Gate: e.g, CurrentSHA: func(context.Context, string) (string, error) { return "", boom }}
	if _, err := w.Handle(bg, job(Approve, "lead")); !errors.Is(err, boom) || e.runs != 0 {
		t.Fatalf("%v runs=%d", err, e.runs)
	}
	// 게이트를 부르지 않았으니 승인 수가 0이고, 다시 시도하면 실행된다.
	w.CurrentSHA = func(context.Context, string) (string, error) { return "abc", nil }
	if res, err := w.Handle(bg, job(Approve, "lead")); err != nil || !res.Executed {
		t.Fatalf("재시도 실패: %+v %v", res, err)
	}
}

func TestWorker_Reject(t *testing.T) {
	e := newWEnv(t, "")
	w := &Worker{Gate: e.g}
	if res, err := w.Handle(bg, job(Reject, "lead")); err != nil || res != (approval.Result{}) {
		t.Fatalf("%+v %v", res, err)
	}
	if _, err := w.Handle(bg, job(Approve, "lead")); !errors.Is(err, approval.ErrRejected) {
		t.Fatalf("거절 뒤 승인: %v", err)
	}
}

func TestWorker_SelfApproval(t *testing.T) {
	e := newWEnv(t, "")
	w := &Worker{Gate: e.g}
	if _, err := w.Handle(bg, job(Approve, "dev")); !errors.Is(err, approval.ErrSelfApproval) {
		t.Fatalf("%v", err)
	}
}

// 게이트에는 저장한 해시가 아니라 누른 버튼의 해시가 간다.
func TestWorker_PassesClickedCardHash(t *testing.T) {
	e := newWEnv(t, "")
	w := &Worker{Gate: e.g}
	j := job(Approve, "lead")
	j.Click.CardSHA256 = strings.Repeat("cd", 32)
	if _, err := w.Handle(bg, j); !errors.Is(err, approval.ErrCardMismatch) || e.runs != 0 {
		t.Fatalf("%v runs=%d", err, e.runs)
	}
}

func TestWorker_Loop(t *testing.T) {
	e := newWEnv(t, "")
	w := &Worker{Gate: e.g}
	done := func(f func()) {
		t.Helper()
		c := make(chan struct{})
		go func() { f(); close(c) }()
		select {
		case <-c:
		case <-time.After(2 * time.Second):
			t.Fatal("Loop이 끝나지 않음")
		}
	}
	ctx, cancel := context.WithCancel(bg)
	cancel()
	done(func() { w.Loop(ctx, make(chan Job)) })

	jobs := make(chan Job, 1)
	jobs <- job(Approve, "lead")
	close(jobs)
	done(func() { w.Loop(bg, jobs) })
	if e.runs != 1 {
		t.Fatalf("닫기 전 작업을 처리하지 못함: runs=%d", e.runs)
	}
}
