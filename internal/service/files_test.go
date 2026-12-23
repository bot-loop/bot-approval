package service

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bot-loop/bot-approval/approval"
	"github.com/bot-loop/bot-approval/signature"
)

const (
	actionsJSON = `[{"action":"create_issue","version":"0123456789abcdef","description":"이슈를 만든다","risk":"medium",` +
		`"revert_kind":"action","revert_action":"close_issue","params":[{"name":"tracker","type":"enum"},{"name":"container","type":"string"},{"name":"title","type":"string"},{"name":"labels","type":"string_list"}]},` +
		`{"action":"block_ip","version":"0123456789abcdef","description":"차단","risk":"high","revert_kind":"expiry","revert_action":"","params":[]}]`
	rulesJSON = `{"create_issue":{"min_approvals":2,"approvers":["person:alice","person:bob","person:carol"]},` +
		`"block_ip":{"min_approvals":2,"approvers":["person:alice","person:bob"]}}`
	usersJSON  = `{"T0001/U0001":"person:alice","T0001/U0002":"person:bob","T0001/U0003":"person:carol","T0001/U0004":"person:dave"}`
	ownersJSON = `{"jira_project_owners":{"PROJ":"team:devex"},"repo_owned_by":{"bot-loop/bot-guard":"team:devex","bot-loop/other":"team:other"},` +
		`"team_members":{"team:devex":["person:alice","person:bob","person:carol","person:dave"],"team:other":["person:dave"]}}`
)

func writeFile(t *testing.T, name, body string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func load(t *testing.T, actions, rules, users string) (Files, error) {
	t.Helper()
	return LoadFiles(writeFile(t, "a.json", actions, 0o600), writeFile(t, "r.json", rules, 0o600),
		writeFile(t, "u.json", users, 0o600), writeFile(t, "o.json", ownersJSON, 0o600))
}

func testFiles(t *testing.T) Files {
	t.Helper()
	f, err := load(t, actionsJSON, rulesJSON, usersJSON)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func swap(t *testing.T, s, old, new string) string {
	t.Helper()
	if !strings.Contains(s, old) {
		t.Fatalf("바꿀 값이 없음: %s", old)
	}
	return strings.Replace(s, old, new, 1)
}

func TestRules_HighRiskNeedsTwo(t *testing.T) {
	one := swap(t, rulesJSON, `"block_ip":{"min_approvals":2`, `"block_ip":{"min_approvals":1`)
	if _, err := load(t, actionsJSON, one, usersJSON); err == nil {
		t.Fatal("risk high에 1인 승인을 받음")
	}
	medium := swap(t, rulesJSON, `"create_issue":{"min_approvals":2`, `"create_issue":{"min_approvals":1`)
	if _, err := load(t, actionsJSON, medium, usersJSON); err != nil {
		t.Fatalf("risk medium의 1인 승인: %v", err)
	}
}

func TestLoadFiles_Rejects(t *testing.T) {
	blockRule := `,"block_ip":{"min_approvals":2,"approvers":["person:alice","person:bob"]}`
	cases := map[string][3]string{
		"액션 빔":       {`[]`, `{}`, usersJSON},
		"액션 모르는 필드":  {swap(t, actionsJSON, `"risk"`, `"extra":1,"risk"`), rulesJSON, usersJSON},
		"액션 중복 키":    {swap(t, actionsJSON, `"risk":"medium"`, `"risk":"medium","risk":"low"`), rulesJSON, usersJSON},
		"액션 정의 오류":   {swap(t, actionsJSON, `"medium"`, `"huge"`), rulesJSON, usersJSON},
		"규칙 빠진 액션":   {actionsJSON, swap(t, rulesJSON, blockRule, ""), usersJSON},
		"없는 액션의 규칙":  {actionsJSON, swap(t, rulesJSON, `{"create_issue"`, `{"other":{"min_approvals":1,"approvers":["person:a"]},"create_issue"`), usersJSON},
		"승인 수 0":     {actionsJSON, swap(t, rulesJSON, `"min_approvals":2`, `"min_approvals":0`), usersJSON},
		"승인 수 17":    {actionsJSON, swap(t, rulesJSON, `"min_approvals":2`, `"min_approvals":17`), usersJSON},
		"승인자 부족":     {actionsJSON, swap(t, rulesJSON, `"min_approvals":2`, `"min_approvals":4`), usersJSON},
		"승인자 중복":     {actionsJSON, swap(t, rulesJSON, `"person:bob"`, `"person:alice"`), usersJSON},
		"사람이 아닌 승인자": {actionsJSON, swap(t, rulesJSON, `"person:bob"`, `"bot:ops"`), usersJSON},
		"규칙 모르는 필드":  {actionsJSON, swap(t, rulesJSON, `"min_approvals"`, `"x":1,"min_approvals"`), usersJSON},
		"사람이 아닌 사용자": {actionsJSON, rulesJSON, swap(t, usersJSON, `"person:dave"`, `"U0004"`)},
		"사용자 중복 키":   {actionsJSON, rulesJSON, swap(t, usersJSON, `"T0001/U0004"`, `"T0001/U0001"`)},
	}
	for name, c := range cases {
		if _, err := load(t, c[0], c[1], c[2]); err == nil {
			t.Errorf("%s: 받음", name)
		}
	}
}

func TestFileRoles(t *testing.T) {
	roles := fileRoles(testFiles(t).Rules)
	p := approval.Proposal{Action: "block_ip"}
	if err := roles.CheckApprover(context.Background(), p, "person:bob"); err != nil {
		t.Fatal(err)
	}
	if err := roles.CheckApprover(context.Background(), p, "person:carol"); !errors.Is(err, approval.ErrNotAllowed) {
		t.Fatalf("다른 액션의 승인자: %v", err)
	}
}

func TestOrderParams(t *testing.T) {
	src := func(approval.Record) (signature.ActionDetail, error) {
		return signature.ActionDetail{TypeVersion: "0123456789abcdef", Params: signature.Params{
			signature.StringParam("zzz", "?"), signature.ListParam("labels", "p1"), signature.StringParam("title", "t"),
		}}, nil
	}
	d, err := testFiles(t).OrderParams(src)(approval.Record{Proposal: approval.Proposal{Action: "create_issue"}})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, p := range d.Params {
		names = append(names, p.Name())
	}
	if got := strings.Join(names, ","); got != "title,labels,zzz" {
		t.Fatalf("순서 %s", got)
	}
}
