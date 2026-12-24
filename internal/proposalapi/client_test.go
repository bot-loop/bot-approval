package proposalapi

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bot-loop/bot-approval/approval"
	"github.com/bot-loop/bot-approval/reqauth"
)

var ctx = context.Background()

const good = `{"proposal_id":"prop-0001","action_type":"create_issue","action_type_version":"0123456789abcdef",` +
	`"target":"bot-loop/bot-guard","params":{"title":"느린 엔드포인트","labels":["p1"]},` +
	`"attachments":[{"name":"a.txt","sha256":"00","size":1}],"reason":"p95 3초","bound_sha":"",` +
	`"requested_by":"bot:ops-board","on_behalf_of":"person:alice","expires_at":1800003600,` +
	`"traceparent":"00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01","status":"pending"}`

func testKey(t *testing.T) reqauth.Key {
	t.Helper()
	k, err := reqauth.ParseKey(strings.Repeat("0c", 32))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func client(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	c, err := New(Config{BaseURL: srv.URL + "/", Key: testKey(t), Roots: roots})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func respond(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

func TestProposal_SignsAndReads(t *testing.T) {
	var caller, path string
	var verifyErr error
	c := client(t, func(w http.ResponseWriter, r *http.Request) {
		path = r.Method + " " + r.RequestURI
		caller, verifyErr = reqauth.Verify(map[string][]reqauth.Key{Caller: {testKey(t)}}, r, nil, time.Now())
		_, _ = w.Write([]byte(good))
	})
	p, err := c.Proposal(ctx, "prop-0001")
	if err != nil {
		t.Fatal(err)
	}
	if verifyErr != nil || caller != "approval" || path != "GET /v1/proposals/prop-0001" {
		t.Fatalf("요청: %q %q %v", path, caller, verifyErr)
	}
	want := approval.Proposal{
		ID: "prop-0001", Action: "create_issue", Target: "bot-loop/bot-guard", Reason: "p95 3초",
		RequestedBy: "person:alice", ExpiresAt: time.Unix(1800003600, 0).UTC(),
		TraceParent: "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
	}
	if p != want {
		t.Fatalf("got %+v", p)
	}
	d, err := c.Detail(approval.Record{Proposal: p})
	if err != nil {
		t.Fatal(err)
	}
	if d.TypeVersion != "0123456789abcdef" || len(d.Params) != 2 || d.Params[0].Name() != "title" ||
		len(d.Attachments) != 1 || d.Attachments[0].Name != "a.txt" {
		t.Fatalf("detail %+v", d)
	}
}

func TestProposal_RejectsBadResponse(t *testing.T) {
	rep := func(old, new string) string {
		if !strings.Contains(good, old) {
			t.Fatalf("바꿀 값이 없음: %s", old)
		}
		return strings.Replace(good, old, new, 1)
	}
	cases := map[string]string{
		"다른 ID":       rep("prop-0001", "prop-0002"),
		"중복 키":        rep(`"reason":"p95 3초"`, `"reason":"p95 3초","reason":"x"`),
		"뒤에 온 중복 키":   rep(`"status":"pending"`, `"reason":"x"`),
		"첨부 null":     rep(`[{"name":"a.txt","sha256":"00","size":1}]`, `[null]`),
		"정수 아님":       rep("1800003600", "1.5"),
		"객체 params 값": rep(`"labels":["p1"]`, `"labels":{}`),
		"JSON 아님":     "<html>secret-marker</html>",
		"상한 초과":       rep(`"status":"pending"`, `"status":"`+strings.Repeat("a", maxBodyBytes)+`"`),
	}
	for _, field := range []string{
		"proposal_id", "action_type", "action_type_version", "target", "params", "attachments",
		"reason", "bound_sha", "requested_by", "on_behalf_of", "expires_at", "traceparent",
	} {
		cases["빠진 "+field] = rep(`"`+field+`":`, `"x_`+field+`":`)
		cases["null "+field] = rep(`"`+field+`":`, `"`+field+`":null,"x_`+field+`":`)
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := client(t, respond(200, body)).Proposal(ctx, "prop-0001")
			if !errors.Is(err, approval.ErrInvalidProposal) {
				t.Fatalf("오류: %v", err)
			}
			if strings.Contains(err.Error(), "secret-marker") {
				t.Fatalf("오류에 본문이 있음: %v", err)
			}
		})
	}
}

func TestProposal_RequesterRules(t *testing.T) {
	cases := []struct{ requestedBy, onBehalfOf, want string }{
		{"bot:ops", "person:alice", "person:alice"},
		{"bot:ops", "", "bot:ops"},
		{"person:alice", "", "person:alice"},
		{"person:alice", "person:alice", "person:alice"},
		{"person:alice", "person:bob", ""},
		{"bot:ops", "bot:other", ""},
		{"bot:ops", "person:", ""},
		{"bot:", "", ""},
		{"alice", "", ""},
		{"", "person:alice", ""},
	}
	for _, tc := range cases {
		body := strings.Replace(good, `"requested_by":"bot:ops-board","on_behalf_of":"person:alice"`,
			`"requested_by":"`+tc.requestedBy+`","on_behalf_of":"`+tc.onBehalfOf+`"`, 1)
		p, err := client(t, respond(200, body)).Proposal(ctx, "prop-0001")
		if tc.want == "" {
			if !errors.Is(err, approval.ErrInvalidProposal) {
				t.Errorf("%+v: %q %v", tc, p.RequestedBy, err)
			}
		} else if err != nil || p.RequestedBy != tc.want {
			t.Errorf("%+v: %q %v", tc, p.RequestedBy, err)
		}
	}
}

func TestProposal_Status(t *testing.T) {
	_, err := client(t, respond(404, "")).Proposal(ctx, "p1")
	if !errors.Is(err, approval.ErrUnknownProposal) {
		t.Fatalf("404: %v", err)
	}
	_, err = client(t, respond(500, "secret-marker")).Proposal(ctx, "p1")
	if err == nil || errors.Is(err, approval.ErrUnknownProposal) || errors.Is(err, approval.ErrInvalidProposal) ||
		!strings.Contains(err.Error(), "500") || strings.Contains(err.Error(), "secret-marker") {
		t.Fatalf("500: %v", err)
	}
}

func TestProposal_DoesNotFollowRedirect(t *testing.T) {
	followed := false
	c := client(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elsewhere" {
			followed = true
			_, _ = w.Write([]byte(good))
			return
		}
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	})
	if _, err := c.Proposal(ctx, "prop-0001"); err == nil || followed {
		t.Fatalf("따라감: %v %v", followed, err)
	}
}

func TestProposal_Timeout(t *testing.T) {
	release := make(chan struct{})
	c := client(t, func(http.ResponseWriter, *http.Request) { <-release })
	defer close(release)
	c.http.Timeout = 50 * time.Millisecond
	if _, err := c.Proposal(ctx, "p1"); err == nil {
		t.Fatal("시간 제한이 없음")
	}
}

func TestNew_RejectsPlainHTTP(t *testing.T) {
	for _, bad := range []string{
		"http://ontology.internal", "http://10.0.0.1:8080", "ftp://127.0.0.1", "ontology:443", "",
		"https://user:pw@ontology", "https://ontology?x=1",
	} {
		if _, err := New(Config{BaseURL: bad, Key: testKey(t)}); err == nil {
			t.Errorf("받음: %q", bad)
		}
	}
	for _, ok := range []string{"https://ontology.internal/api", "http://127.0.0.1:8080", "http://localhost:1", "http://[::1]:1"} {
		if _, err := New(Config{BaseURL: ok, Key: testKey(t)}); err != nil {
			t.Errorf("거부: %q %v", ok, err)
		}
	}
	if _, err := New(Config{BaseURL: "https://ontology"}); err == nil {
		t.Error("키 없이 만들어짐")
	}
}
