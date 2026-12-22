package botrecord

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/bot-loop/bot-approval/approval"
	"github.com/bot-loop/bot-record/record"
)

const (
	parent  = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	traceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	spanID  = "00f067aa0ba902b7"
)

var (
	ctx = context.Background()
	t0  = time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
)

type fixture struct {
	gate  *approval.Gate
	store *approval.MemStore
	spans *tracetest.SpanRecorder
	errs  *[]error
	now   *time.Time
}

func newFixture(t *testing.T, run func(context.Context, string) error) fixture {
	t.Helper()
	sr := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(sr))
	var errs []error
	rec, err := New(Config{
		Tracer: tp.Tracer("test"), Version: "v1", Errors: func(e error) { errs = append(errs, e) },
	})
	if err != nil {
		t.Fatal(err)
	}
	now := t0
	store := approval.NewMemStore()
	g := approval.New(store, func() time.Time { return now }).WithRecorder(rec)
	if run == nil {
		run = func(context.Context, string) error { return nil }
	}
	g.Register("block_ip", approval.Handler{
		Approvers: func(a string) bool { return a != "" },
		Run:       run,
	})
	return fixture{gate: g, store: store, spans: sr, errs: &errs, now: &now}
}

func (f fixture) propose(t *testing.T, required int) {
	t.Helper()
	if err := f.gate.Propose(ctx, approval.Proposal{
		ID: "p1", Action: "block_ip", Target: "203.0.113.10", Reason: "rate", RequestedBy: "dev",
		BoundSHA: "abc123", ExpiresAt: t0.Add(time.Hour), Required: required, TraceParent: parent,
	}); err != nil {
		t.Fatal(err)
	}
}

func attrs(s sdktrace.ReadOnlySpan) map[string]attribute.Value {
	m := map[string]attribute.Value{}
	for _, kv := range s.Attributes() {
		m[string(kv.Key)] = kv.Value
	}
	return m
}

func TestOneTrace(t *testing.T) {
	f := newFixture(t, nil)
	f.propose(t, 2)
	for _, a := range []string{"lead-a", "lead-b"} {
		if _, err := f.gate.Approve(ctx, "p1", a, "abc123"); err != nil {
			t.Fatal(err)
		}
	}
	spans := f.spans.Ended()
	if len(spans) != 4 {
		t.Fatalf("span %d개", len(spans))
	}
	want := []string{"proposed", "approval", "approval", "executed"}
	for i, s := range spans {
		if got := s.SpanContext().TraceID().String(); got != traceID {
			t.Errorf("span %d trace %s", i, got)
		}
		if got := s.Parent().SpanID().String(); got != spanID {
			t.Errorf("span %d 부모 %s", i, got)
		}
		if got := attrs(s)["bot.event"].AsString(); got != want[i] {
			t.Errorf("span %d 사건 %s, 기대 %s", i, got, want[i])
		}
		if s.Name() != "bot.run bot-approval" {
			t.Errorf("span 이름 %s", s.Name())
		}
	}
	if len(*f.errs) != 0 {
		t.Fatalf("Errors 호출: %v", *f.errs)
	}
}

func TestExecutedAttributes(t *testing.T) {
	f := newFixture(t, nil)
	f.propose(t, 2)
	_, _ = f.gate.Approve(ctx, "p1", "lead-a", "abc123")
	_, _ = f.gate.Approve(ctx, "p1", "lead-b", "abc123")
	spans := f.spans.Ended()
	a := attrs(spans[len(spans)-1])
	if a["bot.approval_status"].AsString() != "approved" || a["bot.approved_by"].AsString() != "lead-b" {
		t.Fatalf("속성 틀림: %v", a)
	}
	if _, err := record.ParseAction(a["bot.proposed_action"].AsString()); err != nil {
		t.Fatal(err)
	}
	if _, err := time.Parse(time.RFC3339, a["bot.approval_expires_at"].AsString()); err != nil {
		t.Fatal(err)
	}
	if a["bot.approvals"].AsInt64() != 2 || a["bot.on_behalf_of"].AsString() != "dev" {
		t.Fatalf("속성 틀림: %v", a)
	}
}

func TestRunFailure(t *testing.T) {
	f := newFixture(t, func(context.Context, string) error { return errors.New("boom") })
	f.propose(t, 1)
	if _, err := f.gate.Approve(ctx, "p1", "lead-a", "abc123"); err == nil {
		t.Fatal("Run 오류가 안 나옴")
	}
	spans := f.spans.Ended()
	last := spans[len(spans)-1]
	a := attrs(last)
	if last.Status().Code != codes.Error || a["bot.execution_status"].AsString() != "failure" ||
		a["bot.category"].AsString() != "run_failed" {
		t.Fatalf("실패 기록 틀림: %v %v", last.Status(), a)
	}
}

func TestRefusalCodeHasNoSHA(t *testing.T) {
	f := newFixture(t, nil)
	f.propose(t, 1)
	if _, err := f.gate.Approve(ctx, "p1", "lead-a", "zzz999"); !errors.Is(err, approval.ErrSHAMismatch) {
		t.Fatalf("err: %v", err)
	}
	spans := f.spans.Ended()
	last := spans[len(spans)-1]
	a := attrs(last)
	if a["bot.refusal"].AsString() != "sha_mismatch" || a["bot.category"].AsString() != "refused" {
		t.Fatalf("거부 기록 틀림: %v", a)
	}
	for k, v := range a {
		if k != "bot.approval_bound_sha" && (strings.Contains(v.String(), "abc123") || strings.Contains(v.String(), "zzz999")) {
			t.Errorf("%s에 SHA 값이 있음: %s", k, v.String())
		}
	}
}

func TestExpired(t *testing.T) {
	f := newFixture(t, nil)
	f.propose(t, 1)
	*f.now = t0.Add(2 * time.Hour)
	_, _ = f.gate.Approve(ctx, "p1", "lead-a", "abc123")
	spans := f.spans.Ended()
	a := attrs(spans[len(spans)-1])
	if a["bot.approval_status"].AsString() != "expired" || a["bot.category"].AsString() != "refused" {
		t.Fatalf("만료 기록 틀림: %v", a)
	}
}

func TestBrokenTraceParent(t *testing.T) {
	f := newFixture(t, nil)
	err := f.store.Create(ctx, approval.Proposal{
		ID: "bad", Action: "block_ip", Target: "203.0.113.10", Reason: "rate", RequestedBy: "dev",
		ExpiresAt: t0.Add(time.Hour), Required: 2, TraceParent: "00-x",
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := f.gate.Approve(ctx, "bad", "lead-a", "")
	if err != nil || res.Approvals != 1 || res.Executed {
		t.Fatalf("기록 실패가 게이트 결과를 바꿈: %+v %v", res, err)
	}
	if n := len(f.spans.Ended()); n != 0 {
		t.Fatalf("span %d개", n)
	}
	if len(*f.errs) != 1 {
		t.Fatalf("Errors %d회: %v", len(*f.errs), *f.errs)
	}
}

func TestNewValidates(t *testing.T) {
	tr := sdktrace.NewTracerProvider().Tracer("t")
	noop := func(error) {}
	for name, c := range map[string]Config{
		"Version 빈 값": {Tracer: tr, Errors: noop},
		"Errors nil":  {Tracer: tr, Version: "v1"},
		"Tracer nil":  {Version: "v1", Errors: noop},
	} {
		if _, err := New(c); err == nil {
			t.Errorf("%s인데 New가 성공함", name)
		}
	}
}

func TestToRun(t *testing.T) {
	p := approval.Proposal{
		ID: "p1", Action: "block_ip", Target: "203.0.113.10", Reason: "rate", RequestedBy: "dev",
		BoundSHA: "abc123", ExpiresAt: t0.Add(time.Hour), TraceParent: parent,
	}
	tests := []struct {
		name string
		ev   approval.Event
		want map[string]string
		none []string
	}{
		{"proposed", approval.Event{Kind: approval.EventProposed, Actor: "dev"},
			map[string]string{"bot.trigger": "bot", "bot.execution_status": "success", "bot.approval_status": "pending"},
			[]string{"bot.approved_by"}},
		{"approval", approval.Event{Kind: approval.EventApproval, Actor: "lead-a", Approvals: 1},
			map[string]string{"bot.trigger": "human", "bot.approval_status": "pending", "bot.approved_by": "lead-a"},
			nil},
		{"executed", approval.Event{Kind: approval.EventExecuted, Actor: "lead-b", Approvals: 2},
			map[string]string{"bot.approval_status": "approved", "bot.approved_by": "lead-b", "bot.execution_status": "success"},
			nil},
		{"signed", approval.Event{Kind: approval.EventSigned, Actor: "lead-b", Approvals: 2},
			map[string]string{"bot.approval_status": "approved", "bot.approved_by": "lead-b", "bot.execution_status": "success"},
			[]string{"bot.category"}},
		{"sign failed", approval.Event{Kind: approval.EventFailed, Actor: "lead-b", Err: fmt.Errorf("%w: x", approval.ErrSignFailed)},
			map[string]string{"bot.execution_status": "failure", "bot.approval_status": "approved", "bot.category": "sign_failed"},
			nil},
		{"failed run", approval.Event{Kind: approval.EventFailed, Actor: "lead-a", Err: errors.New("boom")},
			map[string]string{"bot.execution_status": "failure", "bot.approval_status": "approved", "bot.category": "run_failed"},
			nil},
		{"failed check", approval.Event{Kind: approval.EventFailed, Actor: "lead-a", Err: fmt.Errorf("%w: x", approval.ErrInvalidArguments)},
			map[string]string{"bot.execution_status": "failure", "bot.category": "invalid_arguments"},
			nil},
		{"rejected", approval.Event{Kind: approval.EventRejected, Actor: "lead-a"},
			map[string]string{"bot.approval_status": "rejected", "bot.execution_status": "success"},
			[]string{"bot.approved_by"}},
		{"refused expired", approval.Event{Kind: approval.EventRefused, Actor: "lead-a", Err: approval.ErrExpired},
			map[string]string{"bot.approval_status": "expired", "bot.category": "refused"},
			[]string{"bot.refusal", "bot.approved_by"}},
		{"refused self", approval.Event{Kind: approval.EventRefused, Actor: "dev", Err: approval.ErrSelfApproval},
			map[string]string{"bot.approval_status": "pending", "bot.category": "refused", "bot.refusal": "self_approval"},
			[]string{"bot.approved_by"}},
		{"refused card", approval.Event{Kind: approval.EventRefused, Actor: "lead-a", Err: approval.ErrCardMismatch},
			map[string]string{"bot.approval_status": "pending", "bot.category": "refused", "bot.refusal": "card_mismatch"},
			[]string{"bot.approved_by"}},
		{"refused other", approval.Event{Kind: approval.EventRefused, Actor: "x", Err: errors.New("?")},
			map[string]string{"bot.refusal": "other"}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.ev.Proposal, tc.ev.Start, tc.ev.End = p, t0, t0
			r := toRun(tc.ev, "v1")
			if err := r.Validate(nil); err != nil {
				t.Fatal(err)
			}
			for k, want := range tc.want {
				if got, _ := r.Attrs[k].(string); got != want {
					t.Errorf("%s = %q, 기대 %q", k, got, want)
				}
			}
			for _, k := range tc.none {
				if _, ok := r.Attrs[k]; ok {
					t.Errorf("%s가 있으면 안 됨", k)
				}
			}
			if r.Attrs["bot.event"] != string(tc.ev.Kind) || r.Attrs["bot.task_key"] != "p1" ||
				r.Attrs["bot.id"] != "bot-approval" || r.Attrs["bot.data_scope"] != "internal" {
				t.Errorf("공통 속성 틀림: %v", r.Attrs)
			}
		})
	}
}

func TestToRun_NoBoundSHA(t *testing.T) {
	r := toRun(approval.Event{
		Kind:     approval.EventProposed,
		Proposal: approval.Proposal{ID: "p", Action: "a", Target: "t", Reason: "r", RequestedBy: "u", ExpiresAt: t0},
		Start:    t0, End: t0,
	}, "v1")
	if _, ok := r.Attrs["bot.approval_bound_sha"]; ok {
		t.Fatal("빈 SHA를 넣음")
	}
}
