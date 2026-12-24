package ipblock

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/bot-loop/bot-approval/approval"
)

var (
	ctx = context.Background()
	t0  = time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
)

func TestParseTarget(t *testing.T) {
	cases := []struct {
		in, want string // want가 빈 문자열이면 ErrBadTarget
	}{
		{"203.0.113.10", "203.0.113.10/32"},
		{"203.0.113.0/24", "203.0.113.0/24"},
		{"203.0.113.10/24", "203.0.113.0/24"},
		{"2001:db8::1", "2001:db8::1/128"},
		{"::ffff:203.0.113.10", "203.0.113.10/32"},
		{" 203.0.113.10", ""},
		{"203.0.113.10 ", ""},
		{"fe80::1%eth0", ""},
		{"example.com", ""},
		{"", ""},
	}
	for _, c := range cases {
		got, err := ParseTarget(c.in)
		if c.want == "" {
			if !errors.Is(err, ErrBadTarget) {
				t.Errorf("%q: ErrBadTarget 기대, 결과 %v %v", c.in, got, err)
			}
			continue
		}
		if err != nil || got != netip.MustParsePrefix(c.want) {
			t.Errorf("%q: %v %v, 기대 %s", c.in, got, err, c.want)
		}
	}
}

func TestCheck(t *testing.T) {
	cases := []struct {
		in    string
		allow []string
		bad   bool
	}{
		{"203.0.113.10", nil, false},
		{"198.51.100.0/24", nil, false},
		{"192.0.2.1", nil, false},
		{"2001:db8::/48", nil, false},
		{"10.1.2.3", nil, true},
		{"172.16.5.5", nil, true},
		{"192.168.0.1", nil, true},
		{"100.64.0.1", nil, true},
		{"127.0.0.1", nil, true},
		{"169.254.1.1", nil, true},
		{"224.0.0.1", nil, true},
		{"240.0.0.1", nil, true},
		{"0.0.0.0", nil, true},
		{"255.255.255.255", nil, true},
		{"::1", nil, true},
		{"::", nil, true},
		{"fd00::1", nil, true},
		{"fe80::1", nil, true},
		{"ff02::1", nil, true},
		{"::ffff:10.0.0.1", nil, true},
		{"203.0.113.0/23", nil, true},
		{"2001:db8::/47", nil, true},
		{"0.0.0.0/0", nil, true},
		{"198.51.100.7", []string{"198.51.100.0/24"}, true},
		{"198.51.100.0/24", []string{"198.51.100.7/32"}, true},
	}
	for _, c := range cases {
		var allow []netip.Prefix
		for _, a := range c.allow {
			allow = append(allow, netip.MustParsePrefix(a))
		}
		err := Check(c.in, allow)
		if c.bad && !errors.Is(err, ErrProtectedTarget) {
			t.Errorf("%q: ErrProtectedTarget 기대, 결과 %v", c.in, err)
		}
		if !c.bad && err != nil {
			t.Errorf("%q: nil 기대, 결과 %v", c.in, err)
		}
	}
	if err := Check("example.com", nil); !errors.Is(err, ErrBadTarget) {
		t.Errorf("형식 오류가 ErrBadTarget이 아님: %v", err)
	}
}

// fake는 가짜 게이트웨이다. 모드별로 Add 뒤 목록 상태를 바꿔 장치의 오동작을 흉내 낸다.
type fake struct {
	mode     string
	entries  []Entry
	adds     int
	addErr   error
	listErr  error
	preExist *Entry
}

func (f *fake) Add(_ context.Context, e Entry) error {
	f.adds++
	if f.addErr != nil {
		return f.addErr
	}
	switch f.mode {
	case "silent":
		return nil
	case "wider":
		e.Prefix = netip.PrefixFrom(e.Prefix.Addr(), 24).Masked()
	case "shorter":
		e.ExpiresAt = e.ExpiresAt.Add(-time.Hour)
	case "longer":
		e.ExpiresAt = e.ExpiresAt.Add(time.Hour)
	case "noexpiry":
		e.ExpiresAt = time.Time{}
	}
	f.entries = append(f.entries, e)
	return nil
}

func (f *fake) List(context.Context) ([]Entry, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	out := append([]Entry(nil), f.entries...)
	if f.preExist != nil {
		out = append(out, *f.preExist)
	}
	return out, nil
}

func TestRun_Readback(t *testing.T) {
	addErr := errors.New("장치 거부")
	longer := Entry{Prefix: netip.MustParsePrefix("203.0.113.10/32"), ExpiresAt: t0.Add(48 * time.Hour)}
	cases := []struct {
		name string
		f    *fake
		want error // nil이면 성공
		is   func(error) bool
	}{
		{"정상", &fake{}, nil, nil},
		{"조용한 실패", &fake{mode: "silent"}, ErrReadbackMismatch, nil},
		{"다른 대역 저장", &fake{mode: "wider"}, ErrReadbackMismatch, nil},
		{"만료 짧게 저장", &fake{mode: "shorter"}, ErrReadbackMismatch, nil},
		{"만료 없음으로 저장", &fake{mode: "noexpiry"}, ErrReadbackMismatch, nil},
		{"기존 항목이 더 김", &fake{mode: "silent", preExist: &longer}, ErrReadbackMismatch, nil},
		{"정상 저장이어도 더 긴 기존 항목이 남으면 실패", &fake{preExist: &longer}, ErrReadbackMismatch, nil},
		{"기존 항목이 1초 더 김", &fake{preExist: &Entry{Prefix: longer.Prefix, ExpiresAt: t0.Add(24*time.Hour + time.Second)}}, ErrReadbackMismatch, nil},
		{"만료 길게 저장", &fake{mode: "longer"}, ErrReadbackMismatch, nil},
		{"기존 항목의 만료가 같음", &fake{mode: "silent", preExist: &Entry{Prefix: longer.Prefix, ExpiresAt: t0.Add(24 * time.Hour)}}, nil, nil},
		{"기존 항목이 더 짧음", &fake{preExist: &Entry{Prefix: longer.Prefix, ExpiresAt: t0.Add(time.Hour)}}, nil, nil},
		{"다른 대역의 항목이 더 김", &fake{preExist: &Entry{Prefix: netip.MustParsePrefix("198.51.100.7/32"), ExpiresAt: longer.ExpiresAt}}, nil, nil},
		{"Add 오류", &fake{addErr: addErr}, addErr, nil},
		{"List 오류", &fake{listErr: errors.New("읽기 실패")}, ErrReadbackMismatch, nil},
		{"정상 저장이어도 만료 없는 항목이 같이 있으면 실패", &fake{preExist: &Entry{Prefix: longer.Prefix}}, ErrReadbackMismatch, nil},
		{"기존 항목이 만료 없음", &fake{mode: "silent", preExist: &Entry{Prefix: longer.Prefix}}, ErrReadbackMismatch, nil},
	}
	for _, c := range cases {
		err := Run(ctx, c.f, "203.0.113.10", 24*time.Hour, t0)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: 기대 %v, 결과 %v", c.name, c.want, err)
		}
		if c.f.adds != 1 {
			t.Errorf("%s: Add %d회", c.name, c.f.adds)
		}
	}
}

// 기존 항목이 24시간 상한 안이어도 이번에 승인한 만료보다 늦으면 실패다.
func TestRun_LongerThanRequestedWithinMaxTTL(t *testing.T) {
	f := &fake{preExist: &Entry{Prefix: netip.MustParsePrefix("203.0.113.10/32"), ExpiresAt: t0.Add(2 * time.Hour)}}
	if err := Run(ctx, f, "203.0.113.10", time.Hour, t0); !errors.Is(err, ErrReadbackMismatch) {
		t.Fatalf("ErrReadbackMismatch 기대, 결과 %v", err)
	}
}

func TestRun_EntryFields(t *testing.T) {
	f := &fake{}
	now := t0.Add(1500 * time.Millisecond)
	if err := Run(ctx, f, "203.0.113.10/24", time.Hour, now); err != nil {
		t.Fatal(err)
	}
	e := f.entries[0]
	if e.Prefix != netip.MustParsePrefix("203.0.113.0/24") || e.Reason != "bot-approval" ||
		!e.ExpiresAt.Equal(t0.Add(time.Hour+time.Second)) {
		t.Fatalf("항목 값이 다름: %+v", e)
	}
}

func TestRun_TTLBounds(t *testing.T) {
	cases := []struct {
		name string
		ttl  time.Duration
		ok   bool
	}{
		{"0", 0, false},
		{"음수", -time.Hour, false},
		{"1초", time.Second, true},
		{"24시간", 24 * time.Hour, true},
		{"24시간 1나노초", 24*time.Hour + 1, false},
		{"24시간 1초", 24*time.Hour + time.Second, false},
		{"7일", 7 * 24 * time.Hour, false},
	}
	for _, c := range cases {
		f := &fake{}
		err := Run(ctx, f, "203.0.113.10", c.ttl, t0)
		if c.ok {
			if err != nil || f.adds != 1 {
				t.Errorf("TTL %s: 허용 기대, 결과 %v Add %d회", c.name, err, f.adds)
			}
			continue
		}
		if err == nil || f.adds != 0 {
			t.Errorf("TTL %s: Add 없이 거부 기대, 결과 %v Add %d회", c.name, err, f.adds)
		}
	}
}

func newHandler(t *testing.T, f Blocklist, c *time.Time) approval.Handler {
	t.Helper()
	h, err := New(Config{
		List: f, TTL: 24 * time.Hour,
		Approvers: func(a string) bool { return a == "lead-a" || a == "lead-b" },
		Now:       func() time.Time { return *c },
	})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestNew_Rejects(t *testing.T) {
	ok := func(string) bool { return true }
	l := &fake{}
	cases := []struct {
		name string
		c    Config
	}{
		{"List nil", Config{TTL: time.Hour, Approvers: ok}},
		{"Approvers nil", Config{List: l, TTL: time.Hour}},
		{"TTL 0", Config{List: l, Approvers: ok}},
		{"TTL 음수", Config{List: l, TTL: -time.Hour, Approvers: ok}},
		{"TTL 24시간 1초", Config{List: l, TTL: 24*time.Hour + time.Second, Approvers: ok}},
		{"TTL 7일", Config{List: l, TTL: 7 * 24 * time.Hour, Approvers: ok}},
		{"TTL 8일", Config{List: l, TTL: 8 * 24 * time.Hour, Approvers: ok}},
		{"MaxTTL을 올려 24시간을 넘김", Config{List: l, TTL: 48 * time.Hour, MaxTTL: 48 * time.Hour, Approvers: ok}},
		{"TTL은 짧아도 MaxTTL이 24시간을 넘음", Config{List: l, TTL: time.Hour, MaxTTL: 24*time.Hour + time.Second, Approvers: ok}},
		{"TTL이 MaxTTL보다 큼", Config{List: l, TTL: 2 * time.Hour, MaxTTL: time.Hour, Approvers: ok}},
	}
	for _, c := range cases {
		if _, err := New(c.c); err == nil {
			t.Errorf("%s: 오류가 나야 함", c.name)
		}
	}
	if _, err := New(Config{List: l, TTL: 24 * time.Hour, MaxTTL: 24 * time.Hour, Approvers: ok}); err != nil {
		t.Errorf("MaxTTL 24시간은 허용: %v", err)
	}
	h, err := New(Config{List: l, TTL: 24 * time.Hour, Approvers: ok})
	if err != nil {
		t.Fatalf("TTL 24시간은 허용: %v", err)
	}
	if h.MinApprovals != 2 || h.Check == nil || h.Run == nil || h.Approvers == nil {
		t.Fatalf("핸들러 구성이 다름: %+v", h)
	}
}

func propose(t *testing.T, g *approval.Gate, id, target string) {
	t.Helper()
	if err := g.Propose(ctx, approval.Proposal{
		ID: id, Action: "block_ip", Target: target, Reason: "rate",
		RequestedBy: "dev", ExpiresAt: t0.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
}

func TestGate_TwoPersonAndNoFalseSuccess(t *testing.T) {
	now := t0
	clock := func() time.Time { return now }

	t.Run("조용한 실패는 성공으로 기록되지 않음", func(t *testing.T) {
		f := &fake{mode: "silent"}
		store := approval.NewMemStore()
		g := approval.New(store, clock)
		g.Register("block_ip", newHandler(t, f, &now))
		propose(t, g, "p1", "203.0.113.10")

		res, err := g.Approve(ctx, "p1", "lead-a", "")
		if err != nil || res.Executed || f.adds != 0 {
			t.Fatalf("한 명 승인으로 실행됨: %+v %v adds=%d", res, err, f.adds)
		}
		res, err = g.Approve(ctx, "p1", "lead-b", "")
		if !errors.Is(err, ErrReadbackMismatch) || res.Executed {
			t.Fatalf("readback 불일치가 실패로 안 나옴: %+v %v", res, err)
		}
		rec, err := store.Get(ctx, "p1")
		if err != nil || rec.RunErr == "" {
			t.Fatalf("실패가 기록되지 않음: %+v %v", rec, err)
		}
		if _, err := g.Approve(ctx, "p1", "lead-a", ""); !errors.Is(err, approval.ErrAlreadyExecuted) {
			t.Fatalf("실패 뒤 재실행을 막지 못함: %v", err)
		}
		if f.adds != 1 {
			t.Fatalf("Add %d회", f.adds)
		}
	})

	t.Run("더 긴 기존 항목이 남으면 성공으로 기록되지 않음", func(t *testing.T) {
		f := &fake{preExist: &Entry{Prefix: netip.MustParsePrefix("203.0.113.10/32"), ExpiresAt: t0.Add(48 * time.Hour)}}
		store := approval.NewMemStore()
		g := approval.New(store, clock)
		g.Register("block_ip", newHandler(t, f, &now))
		propose(t, g, "p1", "203.0.113.10")
		if _, err := g.Approve(ctx, "p1", "lead-a", ""); err != nil {
			t.Fatal(err)
		}
		res, err := g.Approve(ctx, "p1", "lead-b", "")
		if !errors.Is(err, ErrReadbackMismatch) || res.Executed {
			t.Fatalf("더 긴 항목이 실패로 안 나옴: %+v %v", res, err)
		}
		rec, err := store.Get(ctx, "p1")
		if err != nil || rec.RunErr == "" {
			t.Fatalf("실패가 기록되지 않음: %+v %v", rec, err)
		}
	})

	t.Run("정상 장치는 두 번째 승인에서 실행", func(t *testing.T) {
		f := &fake{}
		store := approval.NewMemStore()
		g := approval.New(store, clock)
		g.Register("block_ip", newHandler(t, f, &now))
		propose(t, g, "p1", "203.0.113.10")
		if _, err := g.Approve(ctx, "p1", "lead-a", ""); err != nil {
			t.Fatal(err)
		}
		res, err := g.Approve(ctx, "p1", "lead-b", "")
		if err != nil || !res.Executed || len(f.entries) != 1 {
			t.Fatalf("실행 안 됨: %+v %v", res, err)
		}
		if rec, _ := store.Get(ctx, "p1"); rec.RunErr != "" {
			t.Fatalf("성공인데 RunErr: %q", rec.RunErr)
		}
	})

	t.Run("사설 대역은 Add 없이 거절", func(t *testing.T) {
		f := &fake{}
		g := approval.New(nil, clock)
		g.Register("block_ip", newHandler(t, f, &now))
		propose(t, g, "p1", "10.0.0.1")
		if _, err := g.Approve(ctx, "p1", "lead-a", ""); err != nil {
			t.Fatal(err)
		}
		if _, err := g.Approve(ctx, "p1", "lead-b", ""); !errors.Is(err, approval.ErrInvalidArguments) {
			t.Fatalf("ErrInvalidArguments 기대: %v", err)
		}
		if f.adds != 0 {
			t.Fatalf("Add가 불림: %d", f.adds)
		}
	})

	t.Run("거절된 제안은 실행되지 않음", func(t *testing.T) {
		f := &fake{}
		g := approval.New(nil, clock)
		g.Register("block_ip", newHandler(t, f, &now))
		propose(t, g, "p1", "203.0.113.10")
		if _, err := g.Approve(ctx, "p1", "lead-a", ""); err != nil {
			t.Fatal(err)
		}
		if err := g.Reject(ctx, "p1", "lead-b"); err != nil {
			t.Fatal(err)
		}
		if _, err := g.Approve(ctx, "p1", "lead-b", ""); !errors.Is(err, approval.ErrRejected) || f.adds != 0 {
			t.Fatalf("거절 뒤 실행됨: %v adds=%d", err, f.adds)
		}
	})

	t.Run("만료된 제안은 실행되지 않음", func(t *testing.T) {
		f := &fake{}
		now = t0
		g := approval.New(nil, clock)
		g.Register("block_ip", newHandler(t, f, &now))
		propose(t, g, "p1", "203.0.113.10")
		if _, err := g.Approve(ctx, "p1", "lead-a", ""); err != nil {
			t.Fatal(err)
		}
		now = t0.Add(2 * time.Hour)
		if _, err := g.Approve(ctx, "p1", "lead-b", ""); !errors.Is(err, approval.ErrExpired) || f.adds != 0 {
			t.Fatalf("만료 뒤 실행됨: %v adds=%d", err, f.adds)
		}
		now = t0
	})

	t.Run("허용 승인자가 아니면 거부", func(t *testing.T) {
		f := &fake{}
		g := approval.New(nil, clock)
		g.Register("block_ip", newHandler(t, f, &now))
		propose(t, g, "p1", "203.0.113.10")
		if _, err := g.Approve(ctx, "p1", "intruder", ""); !errors.Is(err, approval.ErrNotAllowed) {
			t.Fatalf("ErrNotAllowed 기대: %v", err)
		}
	})
}
