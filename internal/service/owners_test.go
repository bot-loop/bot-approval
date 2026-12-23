package service

import (
	"context"
	"errors"
	"testing"

	"github.com/bot-loop/bot-approval/approval"
	"github.com/bot-loop/bot-approval/signature"
)

// 소유 팀을 못 찾은 이슈 생성은 규칙 파일의 승인자가 눌러도 승인되지 않는다.
func TestInteractions_IssueOwner(t *testing.T) {
	cases := []struct {
		name, tracker, container, target string
		want                             string // 비면 승인됨
	}{
		{"소유 팀이 있는 저장소", "github", "bot-loop/bot-guard", "", ""},
		{"소유 팀이 있는 Jira 프로젝트", "jira", "PROJ", "", ""},
		{"repo_owned_by가 없는 저장소", "github", "bot-loop/unowned", "", "owner_unknown"},
		{"설정에 없는 Jira 프로젝트", "jira", "NOPE", "", "owner_unknown"},
		{"다른 트래커의 표에만 있음", "jira", "bot-loop/bot-guard", "", "owner_unknown"},
		{"모르는 트래커", "gitlab", "bot-loop/bot-guard", "", "owner_unknown"},
		{"대상과 container가 다름", "github", "bot-loop/unowned", "bot-loop/bot-guard", "owner_unknown"},
		{"다른 팀의 저장소", "github", "bot-loop/other", "", "not_allowed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.params = issueParams(tc.tracker, tc.container)
			f.put("prop-0001", func(p *approval.Proposal) {
				p.Target = tc.container
				if tc.target != "" {
					p.Target = tc.target
				}
			})
			value := f.cardOf("prop-0001")
			code, body := f.approve(alice, value)
			if tc.want == "" {
				want(t, code, body, 200, outcome("recorded", "", 1, 2))
				return
			}
			want(t, code, body, 200, outcome("refused", tc.want, 0, 2))
			code, body = f.press(alice, "approval.reject", value)
			want(t, code, body, 200, outcome("refused", tc.want, 0, 0))
			if s := f.state("prop-0001"); len(s.Approvers) != 0 || s.Rejected {
				t.Fatalf("상태 %+v", s)
			}
		})
	}
}

// Deps.Roles를 바꿔 끼워도 소유 팀 검사는 남는다.
func TestInteractions_IssueOwnerWithOtherRoles(t *testing.T) {
	f := newFixture(t, func(d *Deps) {
		d.Roles = roleFunc(func(context.Context, approval.Proposal, string) error { return nil })
	})
	f.params = issueParams("github", "bot-loop/unowned")
	f.put("prop-0001", func(p *approval.Proposal) { p.Target = "bot-loop/unowned" })
	code, body := f.approve(alice, f.cardOf("prop-0001"))
	want(t, code, body, 200, outcome("refused", "owner_unknown", 0, 2))
}

type issueMap map[string]Issue

var errGraphDown = errors.New("질의 API 시간 초과")

func (m issueMap) Issue(_ context.Context, id string) (Issue, error) {
	if id == "issue:down" {
		return Issue{}, errGraphDown
	}
	issue, ok := m[id]
	if !ok {
		return Issue{}, approval.ErrOwnerUnknown
	}
	return issue, nil
}

func TestOwnerRoles_CloseIssue(t *testing.T) {
	issues := issueMap{
		"issue:1": {Tracker: "github", Key: "bot-loop/bot-guard#1", Repo: "bot-loop/bot-guard"},
		"issue:2": {Tracker: "github", Key: "bot-loop/bot-guard#2"},
		"issue:3": {Tracker: "github", Key: "bot-loop/unowned#3", Repo: "bot-loop/unowned"},
		"issue:4": {Tracker: "jira", Key: "PROJ-12"},
		"issue:5": {Tracker: "jira", Key: "NOPE-12"},
		"issue:6": {Tracker: "jira", Key: "PROJ"},
		"issue:7": {Tracker: "gitlab", Key: "PROJ-12", Repo: "bot-loop/bot-guard"},
	}
	for _, tc := range []struct {
		name, id, param string
		source          IssueSource
		want            error
	}{
		{"GitHub", "issue:1", "issue:1", issues, nil},
		{"issue_in이 없음", "issue:2", "issue:2", issues, approval.ErrOwnerUnknown},
		{"repo_owned_by가 없음", "issue:3", "issue:3", issues, approval.ErrOwnerUnknown},
		{"Jira", "issue:4", "issue:4", issues, nil},
		{"설정에 없는 Jira 프로젝트", "issue:5", "issue:5", issues, approval.ErrOwnerUnknown},
		{"Jira 이슈 키 형식 오류", "issue:6", "issue:6", issues, approval.ErrOwnerUnknown},
		{"모르는 트래커", "issue:7", "issue:7", issues, approval.ErrOwnerUnknown},
		{"없는 이슈", "issue:9", "issue:9", issues, approval.ErrOwnerUnknown},
		{"대상과 issue 인자가 다름", "issue:1", "issue:3", issues, approval.ErrOwnerUnknown},
		{"질의 API 무응답", "issue:down", "issue:down", issues, errGraphDown},
		{"이슈를 읽을 곳이 없음", "issue:1", "issue:1", nil, approval.ErrOwnerUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := signature.Card{Action: signature.CardAction{Params: []signature.CardParam{
				{Name: "issue", Type: "object_ref", Value: signature.StringParam("issue", tc.param)},
			}}}
			sum, err := c.SHA256()
			if err != nil {
				t.Fatal(err)
			}
			roles := ownerRoles{
				next:   roleFunc(func(context.Context, approval.Proposal, string) error { return nil }),
				owners: testFiles(t).Owners, issues: tc.source,
				card: func(approval.Proposal) (signature.Card, error) { return c, nil },
			}
			p := approval.Proposal{Action: "close_issue", Target: tc.id, CardSHA256: sum}
			if err := roles.CheckApprover(context.Background(), p, "person:alice"); !errors.Is(err, tc.want) {
				t.Fatalf("%v, 원하는 값 %v", err, tc.want)
			}
		})
	}
}

func TestLoadFiles_Owners(t *testing.T) {
	read := func(actions, rules, owners string) error {
		path := ""
		if owners != "" {
			path = writeFile(t, "o.json", owners, 0o600)
		}
		_, err := LoadFiles(writeFile(t, "a.json", actions, 0o600), writeFile(t, "r.json", rules, 0o600),
			writeFile(t, "u.json", usersJSON, 0o600), path)
		return err
	}
	blockOnly := `[{"action":"block_ip","version":"0123456789abcdef","description":"차단","risk":"high","revert_kind":"expiry","revert_action":"","params":[]}]`
	blockRules := `{"block_ip":{"min_approvals":2,"approvers":["person:alice","person:bob"]}}`
	if err := read(blockOnly, blockRules, ""); err != nil {
		t.Fatalf("이슈 액션이 없을 때: %v", err)
	}
	closeActions := swap(t, swap(t, blockOnly, "block_ip", "close_issue"), `"high"`, `"medium"`)
	for name, c := range map[string][3]string{
		"create_issue에 파일 없음": {actionsJSON, rulesJSON, ""},
		"close_issue에 파일 없음":  {closeActions, swap(t, blockRules, "block_ip", "close_issue"), ""},
		"모르는 필드":              {actionsJSON, rulesJSON, swap(t, ownersJSON, `{"jira`, `{"x":{},"jira`)},
		"중복 키":                {actionsJSON, rulesJSON, swap(t, ownersJSON, `"PROJ":`, `"PROJ":"team:other","PROJ":`)},
		"프로젝트 키 형식":           {actionsJSON, rulesJSON, swap(t, ownersJSON, `"PROJ"`, `"PROJ-1"`)},
		"저장소 이름 형식":           {actionsJSON, rulesJSON, swap(t, ownersJSON, `"bot-loop/other"`, `"other"`)},
		"구성원이 없는 팀":           {actionsJSON, rulesJSON, swap(t, ownersJSON, `"team:other":["person:dave"]`, `"team:other":[]`)},
		"팀 이름 형식":             {actionsJSON, rulesJSON, swap(t, ownersJSON, `"team_members":{`, `"team_members":{"devex":["person:dave"],`)},
		"사람이 아닌 구성원":          {actionsJSON, rulesJSON, swap(t, ownersJSON, `"person:dave"`, `"bot:ops"`)},
	} {
		if err := read(c[0], c[1], c[2]); err == nil {
			t.Errorf("%s: 받음", name)
		}
	}
}
