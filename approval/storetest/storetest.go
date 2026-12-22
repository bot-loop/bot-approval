// Package storetest는 approval.Store 구현이 함께 통과해야 하는 규약 테스트를 담는다.
package storetest

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bot-loop/bot-approval/approval"
)

var at = time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)

func proposal(id string, required int) approval.Proposal {
	return approval.Proposal{
		ID: id, Action: "block_ip", Target: "203.0.113.10", Reason: "rate",
		RequestedBy: "dev", BoundSHA: "abc", ExpiresAt: at.Add(time.Hour),
		Required: required, TraceParent: "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
		CardSHA256: strings.Repeat("ab", 32),
	}
}

func seed(t *testing.T, s approval.Store, required int) {
	t.Helper()
	if err := s.Create(context.Background(), proposal("p1", required)); err != nil {
		t.Fatal(err)
	}
}

func approve(t *testing.T, s approval.Store, who string) (int, bool) {
	t.Helper()
	n, claimed, err := s.AddApproval(context.Background(), "p1", who, at)
	if err != nil {
		t.Fatalf("%s 승인 실패: %v", who, err)
	}
	return n, claimed
}

func get(t *testing.T, s approval.Store) approval.Record {
	t.Helper()
	r, err := s.Get(context.Background(), "p1")
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// Run은 Store 구현이 지켜야 할 규약을 검사한다. open은 테스트마다 빈 저장소를 돌려준다.
func Run(t *testing.T, open func(t *testing.T) approval.Store) {
	ctx := context.Background()
	run := func(name string, f func(t *testing.T, s approval.Store)) {
		t.Run(name, func(t *testing.T) { f(t, open(t)) })
	}

	run("create_get", func(t *testing.T, s approval.Store) {
		want := proposal("p1", 2)
		if err := s.Create(ctx, want); err != nil {
			t.Fatal(err)
		}
		got := get(t, s).Proposal
		if !got.ExpiresAt.Equal(want.ExpiresAt) {
			t.Fatalf("ExpiresAt %v, 원래 %v", got.ExpiresAt, want.ExpiresAt)
		}
		got.ExpiresAt = want.ExpiresAt
		if got != want {
			t.Fatalf("제안이 달라짐: %+v, 원래 %+v", got, want)
		}
	})

	run("create_duplicate", func(t *testing.T, s approval.Store) {
		seed(t, s, 1)
		if err := s.Create(ctx, proposal("p1", 1)); !errors.Is(err, approval.ErrDuplicateProposal) {
			t.Fatalf("같은 ID를 받음: %v", err)
		}
	})

	run("get_unknown", func(t *testing.T, s approval.Store) {
		if _, err := s.Get(ctx, "none"); !errors.Is(err, approval.ErrUnknownProposal) {
			t.Fatalf("없는 제안: %v", err)
		}
	})

	run("write_unknown", func(t *testing.T, s approval.Store) {
		if _, claimed, err := s.AddApproval(ctx, "none", "a", at); !errors.Is(err, approval.ErrUnknownProposal) || claimed {
			t.Fatalf("없는 제안 승인: claimed=%v %v", claimed, err)
		}
		if err := s.Reject(ctx, "none", "a", at); !errors.Is(err, approval.ErrUnknownProposal) {
			t.Fatalf("없는 제안 거절: %v", err)
		}
		if err := s.Finish(ctx, "none", nil, at); !errors.Is(err, approval.ErrUnknownProposal) {
			t.Fatalf("없는 제안 결과: %v", err)
		}
	})

	run("approve_below_required", func(t *testing.T, s approval.Store) {
		seed(t, s, 2)
		if n, claimed := approve(t, s, "a"); n != 1 || claimed {
			t.Fatalf("approvals=%d claimed=%v", n, claimed)
		}
		if get(t, s).Claimed {
			t.Fatal("승인 수가 모자란데 선점됨")
		}
	})

	run("approve_claims_at_required", func(t *testing.T, s approval.Store) {
		seed(t, s, 2)
		approve(t, s, "a")
		if n, claimed := approve(t, s, "b"); n != 2 || !claimed {
			t.Fatalf("approvals=%d claimed=%v", n, claimed)
		}
		if !get(t, s).Claimed {
			t.Fatal("Claimed가 거짓")
		}
	})

	run("approve_duplicate", func(t *testing.T, s approval.Store) {
		seed(t, s, 2)
		approve(t, s, "a")
		if _, _, err := s.AddApproval(ctx, "p1", "a", at); !errors.Is(err, approval.ErrDuplicateClick) {
			t.Fatalf("같은 승인자를 다시 받음: %v", err)
		}
		if n := len(get(t, s).Approvers); n != 1 {
			t.Fatalf("승인자 %d명", n)
		}
	})

	run("approve_after_claim", func(t *testing.T, s approval.Store) {
		seed(t, s, 1)
		approve(t, s, "a")
		if _, _, err := s.AddApproval(ctx, "p1", "b", at); !errors.Is(err, approval.ErrAlreadyExecuted) {
			t.Fatalf("선점 뒤 승인을 받음: %v", err)
		}
	})

	run("approve_after_reject", func(t *testing.T, s approval.Store) {
		seed(t, s, 1)
		if err := s.Reject(ctx, "p1", "a", at); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.AddApproval(ctx, "p1", "b", at); !errors.Is(err, approval.ErrRejected) {
			t.Fatalf("거절 뒤 승인을 받음: %v", err)
		}
	})

	run("reject_after_claim", func(t *testing.T, s approval.Store) {
		seed(t, s, 1)
		approve(t, s, "a")
		if err := s.Reject(ctx, "p1", "b", at); !errors.Is(err, approval.ErrAlreadyExecuted) {
			t.Fatalf("선점 뒤 거절을 받음: %v", err)
		}
	})

	run("reject_twice", func(t *testing.T, s approval.Store) {
		seed(t, s, 1)
		if err := s.Reject(ctx, "p1", "a", at); err != nil {
			t.Fatal(err)
		}
		if err := s.Reject(ctx, "p1", "b", at); err != nil {
			t.Fatalf("둘째 거절이 오류: %v", err)
		}
		if r := get(t, s); !r.Rejected || r.RejectedBy != "a" {
			t.Fatalf("Rejected=%v RejectedBy=%q", r.Rejected, r.RejectedBy)
		}
	})

	run("finish_without_claim", func(t *testing.T, s approval.Store) {
		seed(t, s, 1)
		if err := s.Finish(ctx, "p1", nil, at); err == nil {
			t.Fatal("선점 전 Finish를 받음")
		}
	})

	run("finish_twice", func(t *testing.T, s approval.Store) {
		seed(t, s, 1)
		approve(t, s, "a")
		if err := s.Finish(ctx, "p1", nil, at); err != nil {
			t.Fatal(err)
		}
		if err := s.Finish(ctx, "p1", nil, at); err == nil {
			t.Fatal("Finish를 두 번 받음")
		}
	})

	run("finish_records_error", func(t *testing.T, s approval.Store) {
		seed(t, s, 1)
		approve(t, s, "a")
		if err := s.Finish(ctx, "p1", errors.New("boom"), at); err != nil {
			t.Fatal(err)
		}
		if r := get(t, s); r.RunErr != "boom" || !r.Finished {
			t.Fatalf("RunErr=%q Finished=%v", r.RunErr, r.Finished)
		}
	})

	run("get_returns_copy", func(t *testing.T, s approval.Store) {
		seed(t, s, 2)
		approve(t, s, "a")
		r := get(t, s)
		r.Approvers[0] = "changed"
		if got := get(t, s).Approvers[0]; got != "a" {
			t.Fatalf("Get 결과를 바꾸니 저장소가 바뀜: %q", got)
		}
	})

	concurrent := func(t *testing.T, s approval.Store, required int) {
		seed(t, s, required)
		const n = 32
		var (
			wg      sync.WaitGroup
			mu      sync.Mutex
			claimed int
			errs    []error
		)
		for i := range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, c, err := s.AddApproval(ctx, "p1", string(rune('A'+i)), at)
				mu.Lock()
				defer mu.Unlock()
				if c {
					claimed++
				}
				if err != nil {
					errs = append(errs, err)
				}
			}()
		}
		wg.Wait()
		if claimed != 1 {
			t.Fatalf("선점이 %d번", claimed)
		}
		for _, err := range errs {
			if !errors.Is(err, approval.ErrAlreadyExecuted) {
				t.Fatalf("예상 밖 오류: %v", err)
			}
		}
	}
	run("concurrent_claim_once", func(t *testing.T, s approval.Store) { concurrent(t, s, 1) })
	run("concurrent_claim_required2", func(t *testing.T, s approval.Store) { concurrent(t, s, 2) })
}
