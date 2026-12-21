package approval

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)

var ctx = context.Background()

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func setup(t *testing.T, required int) (*Gate, *clock, *int) {
	t.Helper()
	c := &clock{t: t0}
	g := New(nil, c.now)
	runs := 0
	allowed := map[string]bool{"lead-a": true, "lead-b": true, "dev": true}
	g.Register("block_ip", Handler{
		Approvers: func(a string) bool { return allowed[a] },
		Check: func(_ context.Context, target string) error {
			if target == "10.0.0.1" {
				return errors.New("사설 대역은 차단하지 않음")
			}
			return nil
		},
		Run: func(context.Context, string) error { runs++; return nil },
	})
	if err := g.Propose(ctx, Proposal{
		ID: "p1", Action: "block_ip", Target: "203.0.113.10", Reason: "rate",
		RequestedBy: "dev", BoundSHA: "abc", ExpiresAt: t0.Add(time.Hour), Required: required,
	}); err != nil {
		t.Fatal(err)
	}
	return g, c, &runs
}

func TestApprove_RunsOnce(t *testing.T) {
	g, _, runs := setup(t, 1)
	res, err := g.Approve(ctx, "p1", "lead-a", "abc")
	if err != nil || !res.Executed || *runs != 1 {
		t.Fatalf("첫 승인에서 실행 안 됨: %+v %v runs=%d", res, err, *runs)
	}
	if _, err := g.Approve(ctx, "p1", "lead-b", "abc"); !errors.Is(err, ErrAlreadyExecuted) {
		t.Fatalf("두 번째 실행을 막지 못함: %v", err)
	}
	if *runs != 1 {
		t.Fatalf("실행 횟수 %d", *runs)
	}
}

func TestApprove_TwoPerson(t *testing.T) {
	g, _, runs := setup(t, 2)
	res, err := g.Approve(ctx, "p1", "lead-a", "abc")
	if err != nil || res.Executed || *runs != 0 {
		t.Fatalf("한 명 승인으로 실행됨: %+v %v", res, err)
	}
	if _, err := g.Approve(ctx, "p1", "lead-a", "abc"); !errors.Is(err, ErrDuplicateClick) {
		t.Fatalf("같은 사람 두 번 클릭을 셈: %v", err)
	}
	if res, err := g.Approve(ctx, "p1", "lead-b", "abc"); err != nil || !res.Executed {
		t.Fatalf("두 번째 승인자 뒤 실행 안 됨: %+v %v", res, err)
	}
}

func TestApprove_Refusals(t *testing.T) {
	cases := []struct {
		name     string
		approver string
		sha      string
		advance  time.Duration
		want     error
	}{
		{"자기 승인", "dev", "abc", 0, ErrSelfApproval},
		{"권한 없음", "stranger", "abc", 0, ErrNotAllowed},
		{"커밋 바뀜", "lead-a", "def", 0, ErrSHAMismatch},
		{"만료", "lead-a", "abc", time.Hour, ErrExpired},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g, c, runs := setup(t, 1)
			c.t = c.t.Add(tc.advance)
			if _, err := g.Approve(ctx, "p1", tc.approver, tc.sha); !errors.Is(err, tc.want) {
				t.Fatalf("원하는 오류 %v, 받은 오류 %v", tc.want, err)
			}
			if *runs != 0 {
				t.Fatal("거부했는데 실행됨")
			}
		})
	}
}

func TestApprove_CheckBlocksBadTarget(t *testing.T) {
	c := &clock{t: t0}
	g := New(nil, c.now)
	runs := 0
	g.Register("block_ip", Handler{
		Approvers: func(string) bool { return true },
		Check:     func(context.Context, string) error { return errors.New("bad") },
		Run:       func(context.Context, string) error { runs++; return nil },
	})
	if err := g.Propose(ctx, Proposal{ID: "p", Action: "block_ip", Target: "10.0.0.1", RequestedBy: "x", ExpiresAt: t0.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Approve(ctx, "p", "y", ""); !errors.Is(err, ErrInvalidArguments) || runs != 0 {
		t.Fatalf("인자 검사 실패인데 실행됨: %v runs=%d", err, runs)
	}
	if _, err := g.Approve(ctx, "p", "z", ""); !errors.Is(err, ErrAlreadyExecuted) {
		t.Fatalf("검사 실패한 제안을 다시 시도하게 둠: %v", err)
	}
}

func TestReject(t *testing.T) {
	g, _, runs := setup(t, 1)
	if err := g.Reject(ctx, "p1", "stranger"); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("권한 없는 거절 허용: %v", err)
	}
	if err := g.Reject(ctx, "p1", "lead-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Approve(ctx, "p1", "lead-b", "abc"); !errors.Is(err, ErrRejected) || *runs != 0 {
		t.Fatalf("거절 뒤 실행됨: %v", err)
	}
}

func TestPropose_UnknownAction(t *testing.T) {
	g := New(nil, nil)
	if err := g.Propose(ctx, Proposal{ID: "p", Action: "drop_db"}); !errors.Is(err, ErrUnknownAction) {
		t.Fatalf("등록 안 된 행동 제안을 받음: %v", err)
	}
}

func newGate(h Handler) (*Gate, *MemStore) {
	store := NewMemStore()
	g := New(store, func() time.Time { return t0 })
	if h.Approvers == nil {
		h.Approvers = func(string) bool { return true }
	}
	g.Register("act", h)
	return g, store
}

func prop(id string, required int) Proposal {
	return Proposal{
		ID: id, Action: "act", Target: "t", RequestedBy: "dev",
		ExpiresAt: t0.Add(time.Hour), Required: required,
	}
}

func okRun(runs *atomic.Int32) func(context.Context, string) error {
	return func(context.Context, string) error { runs.Add(1); return nil }
}

func TestPropose_DuplicateIDAfterExecution(t *testing.T) {
	var runs atomic.Int32
	g, _ := newGate(Handler{Run: okRun(&runs)})
	if err := g.Propose(ctx, prop("p1", 1)); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Approve(ctx, "p1", "lead", ""); err != nil {
		t.Fatal(err)
	}
	if err := g.Propose(ctx, prop("p1", 1)); !errors.Is(err, ErrDuplicateProposal) {
		t.Fatalf("실행된 제안과 같은 ID를 받음: %v", err)
	}
	if _, err := g.Approve(ctx, "p1", "lead2", ""); !errors.Is(err, ErrAlreadyExecuted) || runs.Load() != 1 {
		t.Fatalf("재제안으로 다시 실행됨: %v runs=%d", err, runs.Load())
	}
}

func TestPropose_Invalid(t *testing.T) {
	cases := []struct {
		name string
		mod  func(*Proposal)
		want error
	}{
		{"요청자 없음", func(p *Proposal) { p.RequestedBy = "" }, ErrInvalidProposal},
		{"대상 없음", func(p *Proposal) { p.Target = "" }, ErrInvalidProposal},
		{"ID 없음", func(p *Proposal) { p.ID = "" }, ErrInvalidProposal},
		{"이미 만료", func(p *Proposal) { p.ExpiresAt = t0 }, ErrExpired},
		{"만료 0 값", func(p *Proposal) { p.ExpiresAt = time.Time{} }, ErrExpired},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var runs atomic.Int32
			g, store := newGate(Handler{Run: okRun(&runs)})
			p := prop("p1", 1)
			tc.mod(&p)
			if err := g.Propose(ctx, p); !errors.Is(err, tc.want) {
				t.Fatalf("원하는 오류 %v, 받은 오류 %v", tc.want, err)
			}
			if _, err := store.Get(ctx, p.ID); !errors.Is(err, ErrUnknownProposal) {
				t.Fatalf("거부한 제안이 저장됨: %v", err)
			}
		})
	}
}

func TestPropose_MinApprovals(t *testing.T) {
	cases := []struct {
		name           string
		min, required  int
		wantExecutedAt int
	}{
		{"MinApprovals 올림", 2, 1, 2},
		{"Required가 더 큼", 2, 3, 3},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var runs atomic.Int32
			g, _ := newGate(Handler{Run: okRun(&runs), MinApprovals: tc.min})
			if err := g.Propose(ctx, prop("p1", tc.required)); err != nil {
				t.Fatal(err)
			}
			for i := 1; i <= tc.wantExecutedAt; i++ {
				res, err := g.Approve(ctx, "p1", string(rune('a'+i)), "")
				if err != nil {
					t.Fatal(err)
				}
				if want := i == tc.wantExecutedAt; res.Executed != want {
					t.Fatalf("%d번째 승인 Executed=%v, 기대 %v", i, res.Executed, want)
				}
			}
			if runs.Load() != 1 {
				t.Fatalf("실행 %d번", runs.Load())
			}
		})
	}
}

func TestApprove_ConcurrentClicksRunOnce(t *testing.T) {
	var runs atomic.Int32
	g, _ := newGate(Handler{Run: okRun(&runs)})
	if err := g.Propose(ctx, prop("p1", 1)); err != nil {
		t.Fatal(err)
	}
	errs := make([]error, 2)
	var wg sync.WaitGroup
	for i, who := range []string{"lead-a", "lead-b"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = g.Approve(ctx, "p1", who, "")
		}()
	}
	wg.Wait()
	if runs.Load() != 1 {
		t.Fatalf("Run %d번", runs.Load())
	}
	nilCount, executed := 0, 0
	for _, err := range errs {
		switch {
		case err == nil:
			nilCount++
		case errors.Is(err, ErrAlreadyExecuted):
			executed++
		default:
			t.Fatalf("예상 밖 오류: %v", err)
		}
	}
	if nilCount != 1 || executed != 1 {
		t.Fatalf("성공 %d, 이미 실행 %d: %v", nilCount, executed, errs)
	}
}

func TestApprove_RunFailureIsRecorded(t *testing.T) {
	g, store := newGate(Handler{Run: func(context.Context, string) error { return errors.New("boom") }})
	if err := g.Propose(ctx, prop("p1", 1)); err != nil {
		t.Fatal(err)
	}
	res, err := g.Approve(ctx, "p1", "lead-a", "")
	if err == nil || res.Executed {
		t.Fatalf("실행 실패를 숨김: %+v %v", res, err)
	}
	if _, err := g.Approve(ctx, "p1", "lead-b", ""); !errors.Is(err, ErrAlreadyExecuted) {
		t.Fatalf("실패한 제안을 다시 실행하게 둠: %v", err)
	}
	if rec, _ := store.Get(ctx, "p1"); rec.RunErr != "boom" || !rec.Finished {
		t.Fatalf("실행 결과 기록: RunErr=%q Finished=%v", rec.RunErr, rec.Finished)
	}
}

type failFinish struct{ *MemStore }

func (failFinish) Finish(context.Context, string, error, time.Time) error {
	return errors.New("db down")
}

func TestApprove_FinishFailureIsReported(t *testing.T) {
	var runs atomic.Int32
	g := New(failFinish{NewMemStore()}, func() time.Time { return t0 })
	g.Register("act", Handler{Approvers: func(string) bool { return true }, Run: okRun(&runs)})
	if err := g.Propose(ctx, prop("p1", 1)); err != nil {
		t.Fatal(err)
	}
	_, err := g.Approve(ctx, "p1", "lead", "")
	if err == nil || !strings.Contains(err.Error(), "실행 결과 기록 실패") {
		t.Fatalf("기록 실패를 알리지 않음: %v", err)
	}
	if runs.Load() != 1 {
		t.Fatalf("Run %d번", runs.Load())
	}
}

type ctxKey struct{}

func TestApprove_PassesContext(t *testing.T) {
	var checkV, runV any
	g, _ := newGate(Handler{
		Check: func(ctx context.Context, _ string) error { checkV = ctx.Value(ctxKey{}); return nil },
		Run:   func(ctx context.Context, _ string) error { runV = ctx.Value(ctxKey{}); return nil },
	})
	if err := g.Propose(ctx, prop("p1", 1)); err != nil {
		t.Fatal(err)
	}
	c := context.WithValue(ctx, ctxKey{}, "v")
	if _, err := g.Approve(c, "p1", "lead", ""); err != nil {
		t.Fatal(err)
	}
	if checkV != "v" || runV != "v" {
		t.Fatalf("컨텍스트 값이 닿지 않음: check=%v run=%v", checkV, runV)
	}
}
