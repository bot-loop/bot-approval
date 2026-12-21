package approval

import (
	"errors"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func setup(t *testing.T, required int) (*Gate, *clock, *int) {
	t.Helper()
	c := &clock{t: t0}
	g := New(c.now)
	runs := 0
	allowed := map[string]bool{"lead-a": true, "lead-b": true, "dev": true}
	g.Register("block_ip", Handler{
		Approvers: func(a string) bool { return allowed[a] },
		Check: func(target string) error {
			if target == "10.0.0.1" {
				return errors.New("사설 대역은 차단하지 않음")
			}
			return nil
		},
		Run: func(string) error { runs++; return nil },
	})
	if err := g.Propose(Proposal{
		ID: "p1", Action: "block_ip", Target: "203.0.113.10", Reason: "rate",
		RequestedBy: "dev", BoundSHA: "abc", ExpiresAt: t0.Add(time.Hour), Required: required,
	}); err != nil {
		t.Fatal(err)
	}
	return g, c, &runs
}

func TestApprove_RunsOnce(t *testing.T) {
	g, _, runs := setup(t, 1)
	res, err := g.Approve("p1", "lead-a", "abc")
	if err != nil || !res.Executed || *runs != 1 {
		t.Fatalf("첫 승인에서 실행 안 됨: %+v %v runs=%d", res, err, *runs)
	}
	if _, err := g.Approve("p1", "lead-b", "abc"); !errors.Is(err, ErrAlreadyExecuted) {
		t.Fatalf("두 번째 실행을 막지 못함: %v", err)
	}
	if *runs != 1 {
		t.Fatalf("실행 횟수 %d", *runs)
	}
}

func TestApprove_TwoPerson(t *testing.T) {
	g, _, runs := setup(t, 2)
	res, err := g.Approve("p1", "lead-a", "abc")
	if err != nil || res.Executed || *runs != 0 {
		t.Fatalf("한 명 승인으로 실행됨: %+v %v", res, err)
	}
	if _, err := g.Approve("p1", "lead-a", "abc"); !errors.Is(err, ErrDuplicateClick) {
		t.Fatalf("같은 사람 두 번 클릭을 셈: %v", err)
	}
	if res, err := g.Approve("p1", "lead-b", "abc"); err != nil || !res.Executed {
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
			if _, err := g.Approve("p1", tc.approver, tc.sha); !errors.Is(err, tc.want) {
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
	g := New(c.now)
	runs := 0
	g.Register("block_ip", Handler{
		Approvers: func(string) bool { return true },
		Check:     func(string) error { return errors.New("bad") },
		Run:       func(string) error { runs++; return nil },
	})
	_ = g.Propose(Proposal{ID: "p", Action: "block_ip", Target: "10.0.0.1", RequestedBy: "x", ExpiresAt: t0.Add(time.Hour)})
	if _, err := g.Approve("p", "y", ""); !errors.Is(err, ErrInvalidArguments) || runs != 0 {
		t.Fatalf("인자 검사 실패인데 실행됨: %v runs=%d", err, runs)
	}
	if _, err := g.Approve("p", "z", ""); !errors.Is(err, ErrAlreadyExecuted) {
		t.Fatalf("검사 실패한 제안을 다시 시도하게 둠: %v", err)
	}
}

func TestReject(t *testing.T) {
	g, _, runs := setup(t, 1)
	if err := g.Reject("p1", "stranger"); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("권한 없는 거절 허용: %v", err)
	}
	if err := g.Reject("p1", "lead-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Approve("p1", "lead-b", "abc"); !errors.Is(err, ErrRejected) || *runs != 0 {
		t.Fatalf("거절 뒤 실행됨: %v", err)
	}
}

func TestPropose_UnknownAction(t *testing.T) {
	g := New(nil)
	if err := g.Propose(Proposal{ID: "p", Action: "drop_db"}); !errors.Is(err, ErrUnknownAction) {
		t.Fatalf("등록 안 된 행동 제안을 받음: %v", err)
	}
}
