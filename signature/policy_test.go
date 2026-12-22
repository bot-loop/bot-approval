package signature

import (
	"errors"
	"slices"
	"testing"

	"github.com/bot-loop/bot-approval/approval"
)

func policyRecord(mutate ...func(*approval.Record)) approval.Record {
	return record(append([]func(*approval.Record){func(r *approval.Record) {
		r.Proposal.Action, r.Proposal.Required, r.Approvers = policyAction, 1, nil
	}}, mutate...)...)
}

func TestIssue_RejectsPolicyApproverFromClick(t *testing.T) {
	rec := policyRecord(func(r *approval.Record) {
		r.Approvers = []string{PolicyApprover(policyAction, typeVersion)}
	})
	env, err := testSigner(t).Issue(rec, t0)
	if !errors.Is(err, ErrInvalidPayload) || env != nil {
		t.Fatalf("사람 승인 목록의 policy 값에 서명: %v %s", err, env)
	}
}

func TestIssuePolicy_OnlyAllowsListedAction(t *testing.T) {
	s := testSigner(t)
	env, err := s.IssuePolicy(policyRecord(), t0)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"policy:post_review_comment@" + typeVersion}
	if p := decodeAndVerify(t, env); !slices.Equal(p.Approvers, want) || p.ActionTypeVersion != typeVersion {
		t.Fatalf("payload %+v", p)
	}
	env, err = s.IssuePolicy(policyRecord(func(r *approval.Record) { r.Proposal.Action = "create_issue" }), t0)
	if !errors.Is(err, ErrInvalidPayload) || env != nil {
		t.Fatalf("허용 밖 액션에 정책 승인: %v %s", err, env)
	}
}

func TestIssuePolicy_RefusesUnsignableStates(t *testing.T) {
	cases := map[string]func(*approval.Record){
		"거절됨":        func(r *approval.Record) { r.Rejected = true },
		"처리됨":        func(r *approval.Record) { r.Finished = true },
		"만료":         func(r *approval.Record) { r.Proposal.ExpiresAt = t0 },
		"사람 승인 있음":   func(r *approval.Record) { r.Approvers = []string{"lead-a"} },
		"Required 2": func(r *approval.Record) { r.Proposal.Required = 2 },
	}
	s := testSigner(t)
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			env, err := s.IssuePolicy(policyRecord(mutate), t0)
			if !errors.Is(err, ErrNotApproved) || env != nil {
				t.Fatalf("서명이 나가거나 오류 종류가 다름: %v %s", err, env)
			}
		})
	}
}
