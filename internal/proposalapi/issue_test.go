package proposalapi

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bot-loop/bot-approval/approval"
	"github.com/bot-loop/bot-approval/internal/service"
	"github.com/bot-loop/bot-approval/reqauth"
)

const goodIssue = `{"id":"issue:I_kwDO-1=","tracker":"github","key":"bot-loop/bot-guard#1","repo":"bot-loop/bot-guard","stale":false,"title":"제목"}`

func TestIssue_SignsAndReads(t *testing.T) {
	var caller, path string
	var verifyErr error
	c := client(t, func(w http.ResponseWriter, r *http.Request) {
		path = r.Method + " " + r.RequestURI
		caller, verifyErr = reqauth.Verify(map[string][]reqauth.Key{Caller: {testKey(t)}}, r, nil, time.Now())
		_, _ = w.Write([]byte(goodIssue))
	})
	got, err := c.Issue(ctx, "issue:I_kwDO-1=")
	if err != nil {
		t.Fatal(err)
	}
	if verifyErr != nil || caller != "approval" || path != "GET /v1/issues/issue:I_kwDO-1=" {
		t.Fatalf("요청: %q %q %v", path, caller, verifyErr)
	}
	if want := (service.Issue{Tracker: "github", Key: "bot-loop/bot-guard#1", Repo: "bot-loop/bot-guard"}); got != want {
		t.Fatalf("got %+v", got)
	}
}

// 없는 이슈는 소유 팀 없음이고, 읽지 못했거나 쓸 수 없는 응답은 판단하지 못한 오류다.
func TestIssue_Refuses(t *testing.T) {
	rep := func(old, new string) string {
		if !strings.Contains(goodIssue, old) {
			t.Fatalf("바꿀 값이 없음: %s", old)
		}
		return strings.Replace(goodIssue, old, new, 1)
	}
	type response struct {
		status  int
		body    string
		unknown bool // approval.ErrOwnerUnknown이어야 함
	}
	cases := map[string]response{
		"없는 이슈":   {404, "", true},
		"서버 오류":   {500, "secret-marker", false},
		"인증 거부":   {401, goodIssue, false},
		"다른 ID":   {200, rep("I_kwDO-1=", "I_2"), false},
		"중복 키":    {200, rep(`"repo":`, `"repo":"bot-loop/other","repo":`), false},
		"낡은 이슈":   {200, rep(`"stale":false`, `"stale":true`), false},
		"JSON 아님": {200, "<html>secret-marker</html>", false},
		"상한 초과":   {200, goodIssue + strings.Repeat(" ", maxBodyBytes), false},
		// 필요한 필드를 다 읽은 뒤에 난 디코드 오류. 필드 누락 검사로는 걸러지지 않는다.
		"stale이 문자열": {200, rep(`"stale":false`, `"stale":"true"`), false},
		"뒤에 온 stale": {200, rep(`"title":"제목"`, `"stale":true`), false},
		"뒤에 온 repo":  {200, rep(`"title":"제목"`, `"repo":"bot-loop/other"`), false},
		"잘린 JSON":    {200, strings.TrimSuffix(goodIssue, "}"), false},
		"JSON 뒤 글자":  {200, goodIssue + "x", false},
	}
	for _, field := range []string{"id", "tracker", "key", "repo", "stale"} {
		cases["빠진 "+field] = response{200, rep(`"`+field+`":`, `"x_`+field+`":`), false}
		cases["null "+field] = response{200, rep(`"`+field+`":`, `"`+field+`":null,"x_`+field+`":`), false}
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := client(t, respond(tc.status, tc.body)).Issue(ctx, "issue:I_kwDO-1=")
			if err == nil || got != (service.Issue{}) {
				t.Fatalf("받음: %+v %v", got, err)
			}
			if errors.Is(err, approval.ErrOwnerUnknown) != tc.unknown || (!tc.unknown && errors.Is(err, approval.ErrNotAllowed)) {
				t.Fatalf("오류 종류: %v", err)
			}
			if strings.Contains(err.Error(), "secret-marker") {
				t.Fatalf("오류에 본문이 있음: %v", err)
			}
		})
	}
}

// 전송 오류는 로그에 남으므로 액션 인자인 이슈 ID를 담지 않는다.
func TestIssue_TransportErrorHidesID(t *testing.T) {
	release := make(chan struct{})
	c := client(t, func(http.ResponseWriter, *http.Request) { <-release })
	defer close(release)
	c.http.Timeout = 50 * time.Millisecond
	_, err := c.Issue(ctx, "issue:id-mark")
	if err == nil || errors.Is(err, approval.ErrNotAllowed) || strings.Contains(err.Error(), "id-mark") {
		t.Fatalf("오류: %v", err)
	}
}

// 경로를 바꾸는 ID로는 요청을 보내지 않는다.
func TestIssue_RejectsBadID(t *testing.T) {
	called := false
	c := client(t, func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusInternalServerError)
	})
	for _, id := range []string{"", "..", "issue:", "issue:../proposals/prop-0001", "issue:1?x=1", "issue:1#a", "issue:1\n", "pr:1", "xissue:1"} {
		if _, err := c.Issue(ctx, id); !errors.Is(err, approval.ErrOwnerUnknown) || called {
			t.Errorf("%q: %v 요청 %v", id, err, called)
		}
	}
}
