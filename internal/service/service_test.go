package service

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bot-loop/bot-approval/approval"
	"github.com/bot-loop/bot-approval/approval/sqlitestore"
	"github.com/bot-loop/bot-approval/approval/storetest"
	"github.com/bot-loop/bot-approval/reqauth"
	"github.com/bot-loop/bot-approval/signature"
)

const (
	alice = "U0001"
	bob   = "U0002"
	carol = "U0003"
	dave  = "U0004" // 승인자 명단에 없음
)

var t0 = time.Unix(1800000000, 0).UTC()

type source struct {
	*storetest.Contents
	mu    sync.Mutex
	down  error
	calls int
}

func (s *source) Proposal(ctx context.Context, id string) (approval.Proposal, error) {
	s.mu.Lock()
	down := s.down
	s.calls++
	s.mu.Unlock()
	if down != nil {
		return approval.Proposal{}, down
	}
	return s.Contents.Proposal(ctx, id)
}

func (s *source) set(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.down = err
}

// faultStore는 오류를 끼워 넣는 상태 저장소다.
type faultStore struct {
	approval.StateStore
	get, add, finish error
}

func (f *faultStore) Get(ctx context.Context, id string) (approval.State, error) {
	if f.get != nil {
		return approval.State{}, f.get
	}
	return f.StateStore.Get(ctx, id)
}

func (f *faultStore) AddApproval(ctx context.Context, id, who string, at time.Time) (int, bool, error) {
	if f.add != nil {
		return 0, false, f.add
	}
	return f.StateStore.AddApproval(ctx, id, who, at)
}

func (f *faultStore) Finish(ctx context.Context, id string, runErr error, at time.Time) error {
	if f.finish != nil {
		return f.finish
	}
	return f.StateStore.Finish(ctx, id, runErr, at)
}

type nopRecorder struct{}

func (nopRecorder) Record(context.Context, approval.Event) {}

type delivery struct {
	mu   sync.Mutex
	docs [][]byte
	err  error
	got  chan struct{}
}

func (d *delivery) Deliver(_ context.Context, _ string, env []byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.err != nil {
		return d.err
	}
	d.docs = append(d.docs, env)
	d.got <- struct{}{}
	return nil
}

func (d *delivery) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.docs)
}

type roleFunc func(ctx context.Context, p approval.Proposal, who string) error

func (f roleFunc) CheckApprover(ctx context.Context, p approval.Proposal, who string) error {
	return f(ctx, p, who)
}

type fixture struct {
	t         *testing.T
	handler   http.Handler
	source    *source
	store     *faultStore
	delivery  *delivery
	signer    *signature.Signer
	files     Files
	keys      map[string]reqauth.Key
	log       *bytes.Buffer
	now       time.Time
	params    signature.Params
	version   string
	detailErr error
	detailOK  int // detailErr를 내기 전에 성공할 읽기 수
}

func newFixture(t *testing.T, edit ...func(*Deps)) *fixture {
	t.Helper()
	states, err := sqlitestore.Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = states.Close() })
	f := &fixture{
		t:        t,
		source:   &source{Contents: storetest.NewContents()},
		store:    &faultStore{StateStore: states},
		delivery: &delivery{got: make(chan struct{}, 8)},
		files:    testFiles(t),
		keys:     map[string]reqauth.Key{},
		log:      &bytes.Buffer{},
		now:      t0,
		version:  "0123456789abcdef",
		params:   issueParams("github", "bot-loop/bot-guard"),
	}
	callers := map[string][]reqauth.Key{}
	for caller, pair := range map[string]string{CallerOntology: "0b", CallerRuntime: "0c"} {
		k, err := reqauth.ParseKey(hexKey(pair))
		if err != nil {
			t.Fatal(err)
		}
		f.keys[caller], callers[caller] = k, []reqauth.Key{k}
	}
	f.signer, err = signature.New(signature.Config{
		KeyID: "k1", Seed: bytes.Repeat([]byte{1}, 32), MaxTTL: time.Hour, Actions: f.files.Actions,
		Action: f.files.OrderParams(func(approval.Record) (signature.ActionDetail, error) {
			if f.detailErr != nil {
				if f.detailOK == 0 {
					return signature.ActionDetail{}, f.detailErr
				}
				f.detailOK--
			}
			return signature.ActionDetail{TypeVersion: f.version, Params: f.params}, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	deps := Deps{
		States: f.store, Source: f.source, Signer: f.signer, Files: f.files, Recorder: nopRecorder{},
		AppID: "A0001", CallerKeys: callers, Delivery: f.delivery,
		Log: slog.New(slog.NewJSONHandler(f.log, nil)), Now: func() time.Time { return f.now },
	}
	for _, e := range edit {
		e(&deps)
	}
	if f.handler, err = New(deps); err != nil {
		t.Fatal(err)
	}
	f.put("prop-0001", nil)
	return f
}

func issueParams(tracker, container string) signature.Params {
	return signature.Params{
		signature.StringParam("tracker", tracker), signature.StringParam("container", container),
		signature.StringParam("title", "secret-param"),
	}
}

// put은 원본에 제안을 넣는다.
func (f *fixture) put(id string, edit func(*approval.Proposal)) {
	p := approval.Proposal{
		ID: id, Action: "create_issue", Target: "bot-loop/bot-guard", Reason: "secret-reason",
		RequestedBy: "person:carol", ExpiresAt: t0.Add(time.Hour),
		TraceParent: "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
	}
	if edit != nil {
		edit(&p)
	}
	f.source.Put(p)
}

func (f *fixture) request(caller, path, body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	if caller != "" {
		reqauth.Sign(r, []byte(body), caller, f.keys[caller], f.now)
	}
	return r
}

func (f *fixture) serve(r *http.Request) (int, string) {
	f.t.Helper()
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	if got := w.Header().Get("Content-Type"); got != "application/json" {
		f.t.Fatalf("Content-Type %q (%d %s)", got, w.Code, w.Body)
	}
	return w.Code, w.Body.String()
}

func proposalRequest(id string) string { return `{"proposal_id":"` + id + `"}` }

func (f *fixture) propose(id string) (int, string) {
	f.t.Helper()
	return f.serve(f.request(CallerOntology, "/v1/proposals", proposalRequest(id)))
}

// cardOf는 접수하고 버튼 값을 돌려준다.
func (f *fixture) cardOf(id string) string {
	f.t.Helper()
	code, body := f.propose(id)
	if code != http.StatusCreated {
		f.t.Fatalf("접수 %d %s", code, body)
	}
	var out struct {
		CardSHA256 string `json:"card_sha256"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		f.t.Fatal(err)
	}
	return out.CardSHA256 + ":" + id
}

func click(t *testing.T, user, action, value string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/interaction.json")
	if err != nil {
		t.Fatal(err)
	}
	s := swap(t, string(b), `"U0001"`, `"`+user+`"`)
	s = swap(t, s, "approval.approve", action)
	return swap(t, s, "__VALUE__", value)
}

func (f *fixture) press(user, action, value string) (int, string) {
	f.t.Helper()
	return f.serve(f.request(CallerRuntime, "/v1/interactions", click(f.t, user, action, value)))
}

func (f *fixture) approve(user, value string) (int, string) {
	f.t.Helper()
	return f.press(user, "approval.approve", value)
}

func (f *fixture) state(id string) approval.State {
	f.t.Helper()
	s, err := f.store.StateStore.Get(context.Background(), id)
	if err != nil {
		f.t.Fatal(err)
	}
	return s
}

func want(t *testing.T, code int, body string, wantCode int, wantBody string) {
	t.Helper()
	if code != wantCode || body != wantBody {
		t.Fatalf("%d %s, 원하는 값 %d %s", code, body, wantCode, wantBody)
	}
}

func outcome(o, code string, approvals, required int) string {
	b, _ := json.Marshal(outcomeBody{o, code, approvals, required})
	return string(b)
}

func errBody(code string) string { return `{"code":"` + code + `"}` }

func TestServer_RejectsUnsigned(t *testing.T) {
	f := newFixture(t)
	value := f.cardOf("prop-0001")
	f.put("prop-0002", nil)
	for path, body := range map[string]string{
		"/v1/proposals":    proposalRequest("prop-0002"),
		"/v1/interactions": click(t, alice, "approval.approve", value),
	} {
		code, got := f.serve(f.request("", path, body))
		want(t, code, got, 401, errBody("unauthorized"))
		r := f.request("", path, body)
		reqauth.Sign(r, []byte(body), CallerRuntime, f.keys[CallerOntology], f.now) // 다른 호출자의 키
		code, got = f.serve(r)
		want(t, code, got, 401, errBody("unauthorized"))
	}
	if _, err := f.store.Get(context.Background(), "prop-0002"); !errors.Is(err, approval.ErrUnknownProposal) {
		t.Fatalf("접수됨: %v", err)
	}
	if got := f.state("prop-0001").Approvers; len(got) != 0 {
		t.Fatalf("승인됨: %v", got)
	}
}

func TestServer_CallerCannotUseOtherPath(t *testing.T) {
	f := newFixture(t)
	value := f.cardOf("prop-0001")
	f.put("prop-0002", nil)
	code, body := f.serve(f.request(CallerRuntime, "/v1/proposals", proposalRequest("prop-0002")))
	want(t, code, body, 403, errBody("wrong_caller"))
	code, body = f.serve(f.request(CallerOntology, "/v1/interactions", click(t, alice, "approval.approve", value)))
	want(t, code, body, 403, errBody("wrong_caller"))
	if _, err := f.store.Get(context.Background(), "prop-0002"); !errors.Is(err, approval.ErrUnknownProposal) || len(f.state("prop-0001").Approvers) != 0 {
		t.Fatal("다른 호출자의 요청이 처리됨")
	}
}

func TestServer_BodyLimitsAndShape(t *testing.T) {
	f := newFixture(t)
	for _, tc := range []struct {
		caller, path, body string
		code               int
		want               string
	}{
		{CallerOntology, "/v1/proposals", `{"proposal_id":"` + strings.Repeat("a", 4<<10) + `"}`, 413, "too_large"},
		{CallerRuntime, "/v1/interactions", strings.Repeat(" ", 256<<10+1), 413, "too_large"},
		{CallerOntology, "/v1/proposals", `{"proposal_id":"prop-0001","action":"x"}`, 400, "bad_request"},
		{CallerOntology, "/v1/proposals", `{"proposal_id":"a","proposal_id":"prop-0001"}`, 400, "bad_request"},
		{CallerOntology, "/v1/proposals", `{"proposal_id":null}`, 400, "bad_request"},
		{CallerOntology, "/v1/proposals", `{"proposal_id":"prop-0001"}x`, 400, "bad_request"},
		{CallerRuntime, "/v1/interactions", `payload=%7B%7D`, 400, "bad_request"},
	} {
		code, body := f.serve(f.request(tc.caller, tc.path, tc.body))
		want(t, code, body, tc.code, errBody(tc.want))
	}
	// 상한 안의 큰 payload는 처리한다. 카드 글이 든 원래 메시지가 함께 온다.
	value := f.cardOf("prop-0001")
	big := swap(t, click(t, alice, "approval.approve", value), `"blocks":[]`, `"blocks":["`+strings.Repeat("a", 200<<10)+`"]`)
	code, body := f.serve(f.request(CallerRuntime, "/v1/interactions", big))
	want(t, code, body, 200, outcome("recorded", "", 1, 2))
}

func TestProposals_CreateAndRepeat(t *testing.T) {
	f := newFixture(t)
	code, first := f.propose("prop-0001")
	if code != 201 || !strings.Contains(first, `"message":{"text":"승인 요청: create_issue"`) ||
		!strings.Contains(first, "필요한 승인 수: 2") {
		t.Fatalf("%d %s", code, first)
	}
	if s := f.state("prop-0001"); s.Required != 2 || !strings.Contains(first, `"card_sha256":"`+s.CardSHA256+`"`) {
		t.Fatalf("상태 %+v", s)
	}
	code, again := f.propose("prop-0001")
	want(t, code, again, 200, first)
	// 원본이 기한을 바꿔도 접수 때 값으로 같은 카드를 다시 보낸다.
	f.put("prop-0001", nil)
	f.source.Put(func() approval.Proposal {
		p, err := f.source.Contents.Proposal(context.Background(), "prop-0001")
		if err != nil {
			t.Fatal(err)
		}
		p.ExpiresAt = t0.Add(48 * time.Hour)
		return p
	}())
	code, again = f.propose("prop-0001")
	want(t, code, again, 200, first)
}

func TestProposals_RejectsBadID(t *testing.T) {
	f := newFixture(t)
	for _, id := range []string{"", ".", "..", "../admin", "a/b", ".x", "-x", "a b", "a?x=1", strings.Repeat("a", 129)} {
		f.put(id, nil)
		code, body := f.propose(id)
		want(t, code, body, 400, errBody("bad_request"))
	}
	if f.source.calls != 0 {
		t.Fatalf("원본을 %d번 읽음", f.source.calls)
	}
}

func TestProposals_Errors(t *testing.T) {
	cases := []struct {
		name  string
		setup func(f *fixture)
		code  int
		want  string
	}{
		{"원본에 없음", func(f *fixture) { f.source.set(approval.ErrUnknownProposal) }, 404, "unknown_proposal"},
		{"원본 응답 형식", func(f *fixture) { f.source.set(approval.ErrInvalidProposal) }, 422, "invalid_proposal"},
		{"원본 무응답", func(f *fixture) { f.source.set(errors.New("timeout")) }, 503, "proposal_unavailable"},
		{"인자를 읽지 못함", func(f *fixture) { f.detailErr = errors.New("timeout") }, 503, "proposal_unavailable"},
		{"저장소 오류", func(f *fixture) { f.store.get = errors.New("db") }, 503, "store_unavailable"},
		{"커밋 묶음", func(f *fixture) {
			f.put("prop-0001", func(p *approval.Proposal) { p.BoundSHA = strings.Repeat("a", 40) })
		}, 422, "bound_sha_unsupported"},
		{"모르는 액션", func(f *fixture) {
			f.put("prop-0001", func(p *approval.Proposal) { p.Action = "drop_table" })
		}, 422, "unknown_action"},
		{"모르는 액션 판", func(f *fixture) { f.version = "ffffffffffffffff" }, 422, "unknown_action"},
		{"정의에 없는 인자", func(f *fixture) { f.params = signature.Params{signature.StringParam("other", "x")} }, 422, "invalid_proposal"},
		{"큰 카드", func(f *fixture) {
			f.params = signature.Params{signature.StringParam("title", strings.Repeat("a", 50000))}
		}, 422, "card_too_large"},
		{"기한 지남", func(f *fixture) { f.now = t0.Add(2 * time.Hour) }, 422, "expired"},
		{"traceparent 없음", func(f *fixture) {
			f.put("prop-0001", func(p *approval.Proposal) { p.TraceParent = "" })
		}, 422, "invalid_proposal"},
		{"요청자 없음", func(f *fixture) {
			f.put("prop-0001", func(p *approval.Proposal) { p.RequestedBy = "" })
		}, 422, "invalid_proposal"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			tc.setup(f)
			code, body := f.propose("prop-0001")
			want(t, code, body, tc.code, errBody(tc.want))
			if _, err := f.store.StateStore.Get(context.Background(), "prop-0001"); !errors.Is(err, approval.ErrUnknownProposal) {
				t.Fatalf("저장됨: %v", err)
			}
		})
	}
}

func TestProposals_RepeatWithChangedCard(t *testing.T) {
	cases := []struct {
		name  string
		setup func(f *fixture, value string)
		code  int
		want  string
	}{
		{"카드만 다름", func(f *fixture, _ string) { f.params = signature.Params{signature.StringParam("title", "other")} }, 409, "proposal_conflict"},
		{"내용이 다름", func(f *fixture, _ string) {
			f.put("prop-0001", func(p *approval.Proposal) { p.RequestedBy = "person:alice" })
		}, 409, "proposal_conflict"},
		{"거절됨", func(f *fixture, v string) { f.press(alice, "approval.reject", v) }, 409, "proposal_conflict"},
		{"선점됨", func(f *fixture, v string) { f.approve(alice, v); f.approve(bob, v) }, 409, "proposal_conflict"},
		{"기한 지남", func(f *fixture, _ string) { f.now = t0.Add(2 * time.Hour) }, 409, "proposal_conflict"},
		{"원본 무응답", func(f *fixture, _ string) { f.source.set(errors.New("timeout")) }, 503, "proposal_unavailable"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			tc.setup(f, f.cardOf("prop-0001"))
			code, body := f.propose("prop-0001")
			want(t, code, body, tc.code, errBody(tc.want))
		})
	}
}

func TestInteractions_ApproveAndSign(t *testing.T) {
	f := newFixture(t)
	value := f.cardOf("prop-0001")

	code, body := f.approve(carol, value)
	want(t, code, body, 200, outcome("refused", "self_approval", 0, 2))
	code, body = f.approve(dave, value)
	want(t, code, body, 200, outcome("refused", "not_allowed", 0, 2))
	code, body = f.approve(alice, strings.Repeat("0", 64)+":prop-0001")
	want(t, code, body, 200, outcome("refused", "card_mismatch", 0, 2))
	code, body = f.approve(alice, value)
	want(t, code, body, 200, outcome("recorded", "", 1, 2))
	code, body = f.approve(alice, value)
	want(t, code, body, 200, outcome("refused", "duplicate_click", 1, 2))
	code, body = f.approve(bob, value)
	want(t, code, body, 200, outcome("signed", "", 2, 2))
	code, body = f.approve(bob, value)
	want(t, code, body, 200, outcome("refused", "already_executed", 2, 2))

	if f.delivery.count() != 1 {
		t.Fatalf("문서 %d개", f.delivery.count())
	}
	v, err := signature.NewVerifier(signature.VerifierConfig{
		Keys: map[string]string{"k1": f.signer.PublicKey()}, MinApprovers: 2, MaxTTL: time.Hour, Actions: f.files.Actions,
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := v.Verify(f.delivery.docs[0], f.now)
	if err != nil {
		t.Fatal(err)
	}
	if a := strings.Join(got.Payload.Approvers, ","); a != "person:alice,person:bob" {
		t.Fatalf("승인자 %s", a)
	}
}

func TestInteractions_Outcomes(t *testing.T) {
	cases := []struct {
		name  string
		setup func(f *fixture)
		code  int
		want  string
	}{
		{"원본 무응답", func(f *fixture) { f.source.set(errors.New("timeout")) }, 503, errBody("proposal_unavailable")},
		{"원본에서 사라짐", func(f *fixture) { f.source.set(approval.ErrUnknownProposal) }, 503, errBody("proposal_unavailable")},
		{"내용 바뀜", func(f *fixture) {
			f.put("prop-0001", func(p *approval.Proposal) { p.Reason = "changed" })
		}, 409, errBody("proposal_changed")},
		{"저장소 읽기 오류", func(f *fixture) { f.store.get = errors.New("db") }, 503, errBody("store_unavailable")},
		{"저장소 쓰기 오류", func(f *fixture) { f.store.add = errors.New("db") }, 503, errBody("store_unavailable")},
		{"역할 확인 때 인자를 읽지 못함", func(f *fixture) { f.detailErr = errors.New("timeout") }, 503, errBody("role_unavailable")},
		{"역할 확인 때 인자가 카드와 다름", func(f *fixture) { f.params = issueParams("jira", "bot-loop/bot-guard") }, 409, errBody("proposal_changed")},
		{"선점 뒤 서명 실패", func(f *fixture) { f.detailErr, f.detailOK = errors.New("timeout"), 1 }, 200, outcome("failed", "sign_failed", 2, 2)},
		{"전달 실패", func(f *fixture) { f.delivery.err = errors.New("disk") }, 200, outcome("failed", "delivery_failed", 2, 2)},
		{"기한 지남", func(f *fixture) { f.now = t0.Add(2 * time.Hour) }, 200, outcome("refused", "expired", 1, 2)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			value := f.cardOf("prop-0001")
			f.approve(alice, value)
			tc.setup(f)
			code, body := f.approve(bob, value)
			want(t, code, body, tc.code, tc.want)
			if f.delivery.count() != 0 {
				t.Fatal("문서가 전달됨")
			}
		})
	}
}

func TestInteractions_Reject(t *testing.T) {
	f := newFixture(t)
	value := f.cardOf("prop-0001")
	code, body := f.press(alice, "approval.reject", value)
	want(t, code, body, 200, outcome("rejected", "", 0, 0))
	code, body = f.approve(bob, value)
	want(t, code, body, 200, outcome("refused", "rejected", 0, 2))
	code, body = f.approve(bob, strings.Repeat("0", 64)+":prop-9999")
	want(t, code, body, 404, errBody("unknown_proposal"))
}

func TestInteractions_RejectsOtherApp(t *testing.T) {
	f := newFixture(t)
	value := f.cardOf("prop-0001")
	body := swap(t, click(t, alice, "approval.approve", value), `"A0001"`, `"A9999"`)
	code, got := f.serve(f.request(CallerRuntime, "/v1/interactions", body))
	want(t, code, got, 403, errBody("wrong_app"))
	if len(f.state("prop-0001").Approvers) != 0 {
		t.Fatal("다른 앱의 클릭이 기록됨")
	}
}

func TestInteractions_RejectsUnknownUser(t *testing.T) {
	f := newFixture(t)
	value := f.cardOf("prop-0001")
	code, got := f.approve("U9999", value)
	want(t, code, got, 403, errBody("unknown_user"))
	// 다른 팀의 같은 사용자 ID도 모르는 사용자다.
	body := strings.ReplaceAll(click(t, alice, "approval.approve", value), "T0001", "T9999")
	code, got = f.serve(f.request(CallerRuntime, "/v1/interactions", body))
	want(t, code, got, 403, errBody("unknown_user"))
}

func TestInteractions_RoleUnavailable(t *testing.T) {
	f := newFixture(t, func(d *Deps) {
		d.Roles = roleFunc(func(context.Context, approval.Proposal, string) error { return errors.New("down") })
	})
	code, body := f.approve(alice, f.cardOf("prop-0001"))
	want(t, code, body, 503, errBody("role_unavailable"))
}

func TestInteractions_DeliversWhenFinishFails(t *testing.T) {
	f := newFixture(t)
	value := f.cardOf("prop-0001")
	f.approve(alice, value)
	f.store.finish = errors.New("finish-broke")
	code, body := f.approve(bob, value)
	want(t, code, body, 200, outcome("signed", "", 2, 2))
	if f.delivery.count() != 1 || !strings.Contains(f.log.String(), "finish-broke") {
		t.Fatalf("문서 %d개, 로그 %s", f.delivery.count(), f.log)
	}
}

func TestInteractions_FinishesAfterClientLeaves(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	f := newFixture(t, func(d *Deps) {
		d.Roles = roleFunc(func(_ context.Context, _ approval.Proposal, who string) error {
			if who == "person:bob" {
				close(entered)
				<-release
			}
			return nil
		})
	})
	value := f.cardOf("prop-0001")
	f.approve(alice, value)

	gone := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		context.AfterFunc(r.Context(), func() { close(gone) })
		f.handler.ServeHTTP(w, r)
	}))
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	body := click(t, bob, "approval.approve", value)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/v1/interactions", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	reqauth.Sign(req, []byte(body), CallerRuntime, f.keys[CallerRuntime], f.now)
	sent := make(chan error, 1)
	go func() {
		res, err := http.DefaultClient.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, res.Body)
			err = res.Body.Close()
		}
		sent <- err
	}()
	wait := func(c <-chan struct{}, what string) {
		t.Helper()
		select {
		case <-c:
		case <-time.After(10 * time.Second):
			t.Fatal("기다리다 실패: " + what)
		}
	}
	wait(entered, "역할 확인")
	cancel()
	if err := <-sent; !errors.Is(err, context.Canceled) {
		t.Fatalf("클라이언트: %v", err)
	}
	wait(gone, "서버가 끊김을 알아챔")
	close(release)
	wait(f.delivery.got, "문서 전달")
}

func TestReplay_ChangesNothing(t *testing.T) {
	f := newFixture(t)
	raw := proposalRequest("prop-0001")
	propose := f.request(CallerOntology, "/v1/proposals", raw)
	replay := func(r *http.Request, body string) (int, string) {
		again := httptest.NewRequest(r.Method, r.RequestURI, strings.NewReader(body))
		again.Header = r.Header.Clone()
		return f.serve(again)
	}
	_, first := f.serve(propose)
	code, body := replay(propose, raw)
	want(t, code, body, 200, first)

	value := f.state("prop-0001").CardSHA256 + ":prop-0001"
	clickA := click(t, alice, "approval.approve", value)
	a := f.request(CallerRuntime, "/v1/interactions", clickA)
	f.serve(a)
	code, body = replay(a, clickA)
	want(t, code, body, 200, outcome("refused", "duplicate_click", 1, 2))
	clickB := click(t, bob, "approval.approve", value)
	b := f.request(CallerRuntime, "/v1/interactions", clickB)
	f.serve(b)
	code, body = replay(b, clickB)
	want(t, code, body, 200, outcome("refused", "already_executed", 2, 2))
	if f.delivery.count() != 1 || len(f.state("prop-0001").Approvers) != 2 {
		t.Fatalf("문서 %d개", f.delivery.count())
	}
}

func TestHealthAndReady(t *testing.T) {
	f := newFixture(t)
	get := func(path string) (int, string) {
		return f.serve(httptest.NewRequest(http.MethodGet, path, nil))
	}
	code, body := get("/healthz")
	want(t, code, body, 200, `{"status":"ok"}`)
	// 원본이 멈춰도 준비 상태다.
	f.source.set(errors.New("down"))
	code, body = get("/readyz")
	want(t, code, body, 200, `{"status":"ok"}`)
	f.store.get = errors.New("db")
	code, body = get("/readyz")
	want(t, code, body, 503, errBody("store_unavailable"))
	code, body = get("/healthz")
	want(t, code, body, 200, `{"status":"ok"}`)
}

func TestRequestLog(t *testing.T) {
	f := newFixture(t)
	value := f.cardOf("prop-0001")
	f.log.Reset()
	f.approve(alice, value)
	var line map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(f.log.Bytes()), &line); err != nil {
		t.Fatalf("%v: %s", err, f.log)
	}
	for k, v := range map[string]any{
		"path": "/v1/interactions", "caller": "runtime", "proposal_id": "prop-0001", "approver": "person:alice",
		"outcome": "recorded", "code": "", "approvals": float64(1), "required": float64(2),
	} {
		if line[k] != v {
			t.Errorf("%s=%v, 원하는 값 %v", k, line[k], v)
		}
	}
	if _, ok := line["duration_ms"]; !ok {
		t.Error("duration_ms 없음")
	}
	if strings.Contains(f.log.String(), "secret-") {
		t.Errorf("로그에 내용이 있음: %s", f.log)
	}
}
