package slackcb

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

const testSecret = "test-secret-not-real"

var nowT = time.Unix(1766400000, 0)

type env struct {
	h    http.Handler
	jobs chan Job
	d    *MemDeduper
}

func newEnv(t *testing.T, queue int, users func(string, string) (string, bool)) *env {
	t.Helper()
	e := &env{jobs: make(chan Job, queue), d: NewMemDeduper(0)}
	if users == nil {
		users = func(team, user string) (string, bool) { return "slack:" + team + ":" + user, true }
	}
	h, err := NewHandler(Config{
		Secret: []byte(testSecret), Now: func() time.Time { return nowT },
		Users: users, Dedupe: e.d, Jobs: e.jobs,
	})
	if err != nil {
		t.Fatal(err)
	}
	e.h = h
	return e
}

func signedReq(method, body string, ts time.Time) *http.Request {
	r := httptest.NewRequest(method, "/slack/actions", strings.NewReader(body))
	tss := strconv.FormatInt(ts.Unix(), 10)
	r.Header.Set("X-Slack-Request-Timestamp", tss)
	r.Header.Set("X-Slack-Signature", sign(testSecret, tss, body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return r
}

func (e *env) do(r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	return w
}

func TestHandler(t *testing.T) {
	good := form(goodPayload)
	otherUser := form(strings.Replace(goodPayload, `"id":"U1","team_id"`, `"id":"U2","team_id"`, 1))
	tests := []struct {
		name  string
		users func(string, string) (string, bool)
		reqs  []*http.Request
		codes []int
		jobs  int
	}{
		{"정상", nil, []*http.Request{signedReq("POST", good, nowT)}, []int{200}, 1},
		{"GET", nil, []*http.Request{signedReq("GET", good, nowT)}, []int{405}, 0},
		{"서명 틀림", nil, []*http.Request{func() *http.Request {
			r := signedReq("POST", good, nowT)
			r.Header.Set("X-Slack-Signature", "v0=00")
			return r
		}()}, []int{401}, 0},
		{"오래된 시각", nil, []*http.Request{signedReq("POST", good, nowT.Add(-301*time.Second))}, []int{401}, 0},
		{"형식 오류", nil, []*http.Request{signedReq("POST", "a=b", nowT)}, []int{400}, 0},
		{"모르는 사용자", func(string, string) (string, bool) { return "", false }, []*http.Request{signedReq("POST", good, nowT)}, []int{403}, 0},
		{"같은 클릭 두 번", nil, []*http.Request{signedReq("POST", good, nowT), signedReq("POST", good, nowT)}, []int{200, 200}, 1},
		{"다른 사용자 같은 제안", nil, []*http.Request{signedReq("POST", good, nowT), signedReq("POST", otherUser, nowT)}, []int{200, 200}, 2},
		{"본문 64KiB 초과", nil, []*http.Request{signedReq("POST", "payload="+strings.Repeat("a", 64<<10), nowT)}, []int{413}, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, 8, tc.users)
			for i, r := range tc.reqs {
				if w := e.do(r); w.Code != tc.codes[i] {
					t.Fatalf("%d번째 응답 %d, want %d", i, w.Code, tc.codes[i])
				} else if w.Body.Len() != 0 {
					t.Fatalf("본문이 비어 있지 않음: %q", w.Body.String())
				}
			}
			if len(e.jobs) != tc.jobs {
				t.Fatalf("큐 %d건, want %d", len(e.jobs), tc.jobs)
			}
		})
	}
}

func TestHandler_JobContents(t *testing.T) {
	e := newEnv(t, 1, nil)
	e.do(signedReq("POST", form(goodPayload), nowT))
	var j Job
	select {
	case j = <-e.jobs:
	default:
		t.Fatal("큐가 비어 있음")
	}
	if j.Approver != "slack:T1:U1" || j.Click.ProposalID != "p1" || j.Click.Decision != Approve || !j.ReceivedAt.Equal(nowT) {
		t.Fatalf("작업 내용 %+v", j)
	}
}

func TestHandler_QueueFullForgets(t *testing.T) {
	e := newEnv(t, 0, nil)
	if w := e.do(signedReq("POST", form(goodPayload), nowT)); w.Code != 503 {
		t.Fatalf("큐 가득인데 %d", w.Code)
	}
	if len(e.jobs) != 0 {
		t.Fatal("큐에 들어감")
	}
	// 같은 요청이 다시 오면(Slack 재시도) 용량이 생긴 큐로 처리돼야 한다.
	jobs := make(chan Job, 1)
	h, err := NewHandler(Config{
		Secret: []byte(testSecret), Now: func() time.Time { return nowT },
		Users:  func(string, string) (string, bool) { return "a", true },
		Dedupe: e.d, Jobs: jobs,
	})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, signedReq("POST", form(goodPayload), nowT))
	if w.Code != 200 || len(jobs) != 1 {
		t.Fatalf("재시도가 처리되지 않음: %d, 큐 %d", w.Code, len(jobs))
	}
}

func TestHandler_ReturnsImmediately(t *testing.T) {
	e := newEnv(t, 1, nil)
	start := time.Now()
	e.do(signedReq("POST", form(goodPayload), nowT))
	if d := time.Since(start); d > 100*time.Millisecond {
		t.Fatalf("응답이 %v 걸림", d)
	}
	if len(e.jobs) != 1 {
		t.Fatal("큐에 안 들어감")
	}
}

func TestNewHandler_Rejects(t *testing.T) {
	ok := Config{
		Secret: []byte("s"), Users: func(string, string) (string, bool) { return "", true },
		Dedupe: NewMemDeduper(0), Jobs: make(chan Job, 1),
	}
	if _, err := NewHandler(ok); err != nil {
		t.Fatalf("정상 설정이 거부됨: %v", err)
	}
	for name, mut := range map[string]func(*Config){
		"빈 Secret":   func(c *Config) { c.Secret = nil },
		"nil Users":  func(c *Config) { c.Users = nil },
		"nil Dedupe": func(c *Config) { c.Dedupe = nil },
		"nil Jobs":   func(c *Config) { c.Jobs = nil },
		"음수 MaxSkew": func(c *Config) { c.MaxSkew = -time.Second },
	} {
		c := ok
		mut(&c)
		if _, err := NewHandler(c); err == nil {
			t.Errorf("%s: 오류가 없음", name)
		}
	}
}
