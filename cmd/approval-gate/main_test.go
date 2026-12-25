package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/bot-loop/bot-approval/internal/service"
	"github.com/bot-loop/bot-approval/reqauth"
	"github.com/bot-loop/bot-approval/signature"
)

const (
	alice = "U0001"
	bob   = "U0002"
	carol = "U0003" // 제안을 요청한 사람
	dave  = "U0004"

	actionsJSON = `[{"action":"create_issue","version":"0123456789abcdef","description":"이슈를 만든다","risk":"medium",` +
		`"revert_kind":"action","revert_action":"close_issue","params":[{"name":"tracker","type":"enum"},{"name":"container","type":"string"},{"name":"title","type":"string"},{"name":"labels","type":"string_list"}]},` +
		`{"action":"close_issue","version":"fedcba9876543210","description":"만든 이슈를 닫는다","risk":"medium",` +
		`"revert_kind":"none","revert_action":"","params":[{"name":"issue","type":"object_ref"}]}]`
	rulesJSON = `{"create_issue":{"min_approvals":2,"approvers":["person:alice","person:bob","person:carol","person:dave"]},` +
		`"close_issue":{"min_approvals":2,"approvers":["person:alice","person:bob","person:carol","person:dave"]}}`
	usersJSON  = `{"T0001/U0001":"person:alice","T0001/U0002":"person:bob","T0001/U0003":"person:carol","T0001/U0004":"person:dave"}`
	ownersJSON = `{"jira_project_owners":{"PROJ":"team:devex"},"repo_owned_by":{"bot-loop/bot-guard":"team:devex","bot-loop/other":"team:other"},` +
		`"team_members":{"team:devex":["person:alice","person:bob","person:carol","person:dave"],"team:other":["person:dave"]}}`

	reasonMark = "reason-mark-7f3a"
	paramMark  = "param-mark-91c2"
)

// harness는 실행 파일 하나와 가짜 제안 원본, 가짜 OTLP 수집기, 설정 파일을 만든다.
type harness struct {
	t         *testing.T
	bin       string
	env       map[string]string
	outbox    string
	seed      []byte
	secrets   []string // 로그와 DB에 없어야 하는 값
	keys      map[string]reqauth.Key
	expires   int64
	mu        sync.Mutex
	reason    string
	badOrigin error // 원본이 받은 요청의 서명 오류
	traces    atomic.Int32
}

func randomHex(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func build(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "approval-gate")
	out, err := exec.Command("go", "build", "-race", "-o", bin, ".").CombinedOutput()
	if err != nil {
		t.Fatalf("빌드: %v\n%s", err, out)
	}
	return bin
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{t: t, bin: build(t), keys: map[string]reqauth.Key{}, expires: time.Now().Add(time.Hour).Unix(), reason: reasonMark}
	dir := t.TempDir()
	write := func(name, body string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	h.outbox = newOutbox(t)

	seed, ontologyKey, runtimeKey, apiKey := randomHex(t), randomHex(t), randomHex(t), randomHex(t)
	h.secrets = []string{seed, ontologyKey, runtimeKey, apiKey}
	var err error
	if h.seed, err = hex.DecodeString(seed); err != nil {
		t.Fatal(err)
	}
	for caller, text := range map[string]string{
		service.CallerOntology: ontologyKey, service.CallerRuntime: runtimeKey, "approval": apiKey,
	} {
		if h.keys[caller], err = reqauth.ParseKey(text); err != nil {
			t.Fatal(err)
		}
	}

	origin := httptest.NewTLSServer(http.HandlerFunc(h.serveOrigin))
	t.Cleanup(origin.Close)
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.traces.Add(1)
		w.Header().Set("Content-Type", "application/x-protobuf")
	}))
	t.Cleanup(collector.Close)

	h.env = map[string]string{
		"APPROVAL_LISTEN":                "127.0.0.1:0",
		"APPROVAL_STORE":                 "sqlite",
		"APPROVAL_SQLITE_PATH":           filepath.Join(dir, "approval.db"),
		"APPROVAL_KEY_ID":                "k1",
		"APPROVAL_SEED_FILE":             write("seed", seed+"\n"),
		"APPROVAL_MAX_TTL_SECS":          "3600",
		"APPROVAL_ACTIONS_FILE":          write("actions.json", actionsJSON),
		"APPROVAL_RULES_FILE":            write("rules.json", rulesJSON),
		"APPROVAL_USERS_FILE":            write("users.json", usersJSON),
		"APPROVAL_OWNERS_FILE":           write("owners.json", ownersJSON),
		"APPROVAL_SLACK_APP_ID":          "A0001",
		"APPROVAL_CALLER_KEYS_ENV":       "TEST_CALLER_KEYS",
		"TEST_CALLER_KEYS":               `{"ontology":["` + ontologyKey + `"],"runtime":["` + runtimeKey + `"]}`,
		"APPROVAL_PROPOSAL_API_URL":      origin.URL,
		"APPROVAL_PROPOSAL_API_KEY_FILE": write("api-key", apiKey),
		"APPROVAL_PROPOSAL_API_CA_FILE": write("ca.pem", string(pem.EncodeToMemory(
			&pem.Block{Type: "CERTIFICATE", Bytes: origin.Certificate().Raw}))),
		"APPROVAL_OUTBOX_DIR":      h.outbox,
		"APPROVAL_OTLP_TRACES_URL": collector.URL + "/v1/traces",
	}
	return h
}

func newOutbox(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func (h *harness) setReason(s string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.reason = s
}

// originIssues는 가짜 온톨로지에 있는 이슈다. close-<이름> 제안이 issue:<이름>을 닫는다.
var originIssues = map[string]string{
	"owned": `{"id":"issue:owned","tracker":"github","key":"bot-loop/bot-guard#1","repo":"bot-loop/bot-guard","stale":false}`,
	"jira":  `{"id":"issue:jira","tracker":"jira","key":"PROJ-12","repo":"","stale":false}`,
	"other": `{"id":"issue:other","tracker":"github","key":"bot-loop/other#1","repo":"bot-loop/other","stale":false}`,
	"stale": `{"id":"issue:stale","tracker":"github","key":"bot-loop/bot-guard#2","repo":"bot-loop/bot-guard","stale":true}`,
}

// serveOrigin은 가짜 제안 API와 이슈 조회 API다. 인자는 정의와 다른 순서로 준다.
func (h *harness) serveOrigin(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	caller, err := reqauth.Verify(map[string][]reqauth.Key{"approval": {h.keys["approval"]}}, r, nil, time.Now())
	if err != nil || caller != "approval" {
		h.badOrigin = errors.Join(h.badOrigin, err)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if name, ok := strings.CutPrefix(r.URL.Path, "/v1/issues/issue:"); ok && originIssues[name] != "" {
		_, _ = io.WriteString(w, originIssues[name])
		return
	}
	if name, ok := strings.CutPrefix(r.URL.Path, "/v1/proposals/close-"); ok {
		_, _ = io.WriteString(w, `{"proposal_id":"close-`+name+`","action_type":"close_issue","action_type_version":"fedcba9876543210",`+
			`"target":"issue:`+name+`","params":{"issue":"issue:`+name+`"},"attachments":[],"reason":"고침","bound_sha":"",`+
			`"requested_by":"bot:ops-board","on_behalf_of":"person:carol","expires_at":`+strconv.FormatInt(h.expires, 10)+
			`,"traceparent":"00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"}`)
		return
	}
	if r.URL.Path != "/v1/proposals/prop-0001" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	_, _ = io.WriteString(w, `{"proposal_id":"prop-0001","action_type":"create_issue","action_type_version":"0123456789abcdef",`+
		`"target":"bot-loop/bot-guard","params":{"labels":["p1"],"title":"`+paramMark+`","container":"bot-loop/bot-guard","tracker":"github"},"attachments":[],`+
		`"reason":"`+h.reason+`","bound_sha":"","requested_by":"bot:ops-board","on_behalf_of":"person:carol",`+
		`"expires_at":`+strconv.FormatInt(h.expires, 10)+`,"traceparent":"00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"}`)
}

// logBuffer는 표준 오류를 모으고 listening 줄의 주소를 알린다.
type logBuffer struct {
	mu   sync.Mutex
	buf  bytes.Buffer
	addr chan string
	sent bool
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.buf.Write(p)
	lines := strings.Split(l.buf.String(), "\n")
	for _, line := range lines[:len(lines)-1] {
		var v struct {
			Msg  string `json:"msg"`
			Addr string `json:"addr"`
		}
		if !l.sent && json.Unmarshal([]byte(line), &v) == nil && v.Msg == "listening" {
			l.sent = true
			l.addr <- v.Addr
		}
	}
	return len(p), nil
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

type process struct {
	h      *harness
	cmd    *exec.Cmd
	log    *logBuffer
	url    string
	exited chan error
}

func (h *harness) command(env map[string]string) *exec.Cmd {
	cmd := exec.Command(h.bin)
	cmd.Env = []string{}
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	return cmd
}

func (h *harness) start(env map[string]string) *process {
	h.t.Helper()
	p := &process{h: h, cmd: h.command(env), log: &logBuffer{addr: make(chan string, 1)}, exited: make(chan error, 1)}
	p.cmd.Stderr = p.log
	if err := p.cmd.Start(); err != nil {
		h.t.Fatal(err)
	}
	go func() { p.exited <- p.cmd.Wait() }()
	h.t.Cleanup(func() { _ = p.cmd.Process.Kill() })
	select {
	case addr := <-p.log.addr:
		p.url = "http://" + addr
	case err := <-p.exited:
		h.t.Fatalf("시작 실패: %v\n%s", err, p.log)
	case <-time.After(30 * time.Second):
		h.t.Fatalf("listening 로그가 없음\n%s", p.log)
	}
	return p
}

// stop은 SIGTERM으로 끝내고 종료 코드 0을 확인한다.
func (p *process) stop() {
	p.h.t.Helper()
	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		p.h.t.Fatal(err)
	}
	select {
	case err := <-p.exited:
		if err != nil {
			p.h.t.Fatalf("종료: %v\n%s", err, p.log)
		}
	case <-time.After(30 * time.Second):
		p.h.t.Fatalf("끝나지 않음\n%s", p.log)
	}
}

// send는 서명한 요청을 보낸다. 시험 goroutine이 아닌 곳에서도 부른다.
func (p *process) send(caller, path, body string) (int, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.url+path, strings.NewReader(body))
	if err != nil {
		return 0, "", err
	}
	reqauth.Sign(req, []byte(body), caller, p.h.keys[caller], time.Now())
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, "", err
	}
	b, err := io.ReadAll(res.Body)
	return res.StatusCode, string(b), errors.Join(err, res.Body.Close())
}

func (p *process) propose() (int, string) {
	p.h.t.Helper()
	return p.proposeID("prop-0001")
}

func (p *process) proposeID(id string) (int, string) {
	p.h.t.Helper()
	code, body, err := p.send(service.CallerOntology, "/v1/proposals", `{"proposal_id":"`+id+`"}`)
	if err != nil {
		p.h.t.Fatal(err)
	}
	return code, body
}

// approveBody는 고정 payload에서 사용자와 버튼 값만 바꾼다.
func (h *harness) approveBody(user, value string) string {
	h.t.Helper()
	b, err := os.ReadFile("../../internal/service/testdata/interaction.json")
	if err != nil {
		h.t.Fatal(err)
	}
	return strings.NewReplacer(`"U0001"`, `"`+user+`"`, "__VALUE__", value).Replace(string(b))
}

func (p *process) approve(user, value string) (int, string) {
	p.h.t.Helper()
	code, body, err := p.send(service.CallerRuntime, "/v1/interactions", p.h.approveBody(user, value))
	if err != nil {
		p.h.t.Fatal(err)
	}
	return code, body
}

func want(t *testing.T, code int, body string, wantCode int, wantBody string) {
	t.Helper()
	if code != wantCode || body != wantBody {
		t.Fatalf("%d %s, 원하는 값 %d %s", code, body, wantCode, wantBody)
	}
}

func buttonValue(t *testing.T, body string) string {
	t.Helper()
	var v struct {
		ProposalID string `json:"proposal_id"`
		CardSHA256 string `json:"card_sha256"`
	}
	if err := json.Unmarshal([]byte(body), &v); err != nil || v.CardSHA256 == "" {
		t.Fatalf("접수 응답 %s %v", body, err)
	}
	return v.CardSHA256 + ":" + v.ProposalID
}

func documents(t *testing.T, dir string) [][]byte {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	var out [][]byte
	for _, path := range paths {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, b)
	}
	return out
}

func (h *harness) verify(doc []byte) signature.Payload {
	h.t.Helper()
	files, err := service.LoadFiles(h.env["APPROVAL_ACTIONS_FILE"], h.env["APPROVAL_RULES_FILE"], h.env["APPROVAL_USERS_FILE"], h.env["APPROVAL_OWNERS_FILE"])
	if err != nil {
		h.t.Fatal(err)
	}
	signer, err := signature.New(signature.Config{KeyID: "k1", Seed: h.seed, MaxTTL: time.Hour})
	if err != nil {
		h.t.Fatal(err)
	}
	v, err := signature.NewVerifier(signature.VerifierConfig{
		Keys: map[string]string{"k1": signer.PublicKey()}, MinApprovers: 2, MaxTTL: time.Hour, Actions: files.Actions,
	})
	if err != nil {
		h.t.Fatal(err)
	}
	got, err := v.Verify(doc, time.Now())
	if err != nil {
		h.t.Fatal(err)
	}
	return got.Payload
}

// flow는 접수부터 재시작을 거쳐 승인 문서 발급까지 돌리고 두 실행의 로그를 돌려준다.
func flow(t *testing.T, h *harness) string {
	t.Helper()
	p := h.start(h.env)
	code, first := p.propose()
	if code != 201 {
		t.Fatalf("접수 %d %s\n%s", code, first, p.log)
	}
	code, again := p.propose()
	want(t, code, again, 200, first)
	value := buttonValue(t, first)

	code, body := p.approve(carol, value)
	want(t, code, body, 200, `{"outcome":"refused","code":"self_approval","approvals":0,"required":2}`)
	code, body = p.approve(alice, value)
	want(t, code, body, 200, `{"outcome":"recorded","code":"","approvals":1,"required":2}`)
	code, body = p.approve(alice, value)
	want(t, code, body, 200, `{"outcome":"refused","code":"duplicate_click","approvals":1,"required":2}`)
	p.stop()
	firstLog := p.log.String()

	p = h.start(h.env)
	h.setReason("바뀐 이유")
	code, body = p.approve(bob, value)
	want(t, code, body, 409, `{"code":"proposal_changed"}`)
	h.setReason(reasonMark)
	code, body = p.approve(bob, value)
	want(t, code, body, 200, `{"outcome":"signed","code":"","approvals":2,"required":2}`)

	docs := documents(t, h.outbox)
	if len(docs) != 1 {
		t.Fatalf("문서 %d개", len(docs))
	}
	payload := h.verify(docs[0])
	if got := strings.Join(payload.Approvers, ","); got != "person:alice,person:bob" {
		t.Fatalf("승인자 %s", got)
	}
	var names []string
	for _, param := range payload.Params {
		names = append(names, param.Name())
	}
	if got := strings.Join(names, ","); got != "tracker,container,title,labels" {
		t.Fatalf("params 순서 %s", got)
	}
	code, body = p.approve(bob, value)
	want(t, code, body, 200, `{"outcome":"refused","code":"already_executed","approvals":2,"required":2}`)
	if len(documents(t, h.outbox)) != 1 {
		t.Fatal("문서가 늘어남")
	}
	p.stop()
	if h.badOrigin != nil {
		t.Fatalf("제안 API 요청 서명: %v", h.badOrigin)
	}
	if h.traces.Load() == 0 {
		t.Fatal("span을 내보내지 않음")
	}
	return firstLog + p.log.String()
}

func TestBinary_ProposeApproveSign(t *testing.T) {
	flow(t, newHarness(t))
}

// 온톨로지에서 읽은 이슈의 소유 팀 구성원만 close_issue를 승인할 수 있다.
func TestBinary_CloseIssue(t *testing.T) {
	h := newHarness(t)
	p := h.start(h.env)
	card := func(name string) string {
		t.Helper()
		code, body := p.proposeID("close-" + name)
		if code != 201 {
			t.Fatalf("%s 접수 %d %s\n%s", name, code, body, p.log)
		}
		return buttonValue(t, body)
	}
	recorded := `{"outcome":"recorded","code":"","approvals":1,"required":2}`
	for _, tc := range []struct {
		name string
		code int
		body string
	}{
		{"jira", 200, recorded},
		{"other", 200, `{"outcome":"refused","code":"not_allowed","approvals":0,"required":2}`},
		{"missing", 200, `{"outcome":"refused","code":"owner_unknown","approvals":0,"required":2}`},
		{"stale", 503, `{"code":"role_unavailable"}`},
	} {
		if code, body := p.approve(alice, card(tc.name)); code != tc.code || body != tc.body {
			t.Errorf("%s: %d %s, 원하는 값 %d %s", tc.name, code, body, tc.code, tc.body)
		}
	}

	value := card("owned")
	code, body := p.approve(alice, value)
	want(t, code, body, 200, recorded)
	code, body = p.approve(bob, value)
	want(t, code, body, 200, `{"outcome":"signed","code":"","approvals":2,"required":2}`)
	docs := documents(t, h.outbox)
	if len(docs) != 1 {
		t.Fatalf("문서 %d개", len(docs))
	}
	if got := h.verify(docs[0]); got.Action != "close_issue" || got.Target != "issue:owned" {
		t.Fatalf("승인 문서 %s %s", got.Action, got.Target)
	}
	p.stop()
	if h.badOrigin != nil {
		t.Fatalf("온톨로지 요청 서명: %v", h.badOrigin)
	}
}

func TestBinary_LogsHideSecretsAndContent(t *testing.T) {
	h := newHarness(t)
	log := flow(t, h)
	if !strings.Contains(log, `"proposal_id":"prop-0001"`) {
		t.Fatalf("요청 로그가 없음: %s", log)
	}
	stored := log
	paths, err := filepath.Glob(h.env["APPROVAL_SQLITE_PATH"] + "*")
	if err != nil || len(paths) == 0 {
		t.Fatalf("DB 파일 %v %v", paths, err)
	}
	for _, path := range paths {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		stored += string(b)
	}
	for _, mark := range append([]string{reasonMark, paramMark, "바뀐 이유"}, h.secrets...) {
		if strings.Contains(stored, mark) {
			t.Errorf("로그나 DB에 값이 있음: %s", mark)
		}
	}
}

func TestBinary_ExitCodes(t *testing.T) {
	h := newHarness(t)
	commaRules := filepath.Join(t.TempDir(), "rules.json")
	if err := os.WriteFile(commaRules, []byte(strings.Replace(rulesJSON, "person:alice", "person:kim,lee", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		key, value string
		code       int
	}{
		"설정 오류":      {"APPROVAL_STORE", "memory", 2},
		"설정 파일 오류":   {"APPROVAL_RULES_FILE", "/nonexistent", 2},
		"쉼표가 든 승인자":  {"APPROVAL_RULES_FILE", commaRules, 2},
		"소유 팀 파일 없음": {"APPROVAL_OWNERS_FILE", "", 2},
		"평문 원본 주소":   {"APPROVAL_PROPOSAL_API_URL", "http://ontology.internal", 2},
		"저장소 열기 실패":  {"APPROVAL_SQLITE_PATH", "/nonexistent/a.db", 1},
		"폴더 없음":      {"APPROVAL_OUTBOX_DIR", "/nonexistent", 1},
	} {
		env := map[string]string{}
		for k, v := range h.env {
			env[k] = v
		}
		env[tc.key] = tc.value
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		cmd := exec.CommandContext(ctx, h.bin)
		cmd.Env = h.command(env).Env
		out, err := cmd.CombinedOutput()
		cancel()
		exit, ok := errors.AsType[*exec.ExitError](err)
		if !ok || exit.ExitCode() != tc.code {
			t.Errorf("%s: %v, 원하는 종료 코드 %d\n%s", name, err, tc.code, out)
		}
	}
}
