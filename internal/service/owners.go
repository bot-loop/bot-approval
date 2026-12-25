package service

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"

	"github.com/bot-loop/bot-approval/approval"
	"github.com/bot-loop/bot-approval/signature"
)

// 온톨로지 정의에서 role_scope가 target_owner인 이슈 액션이다. 대상의 소유 팀 구성원만 승인할 수 있다.
const (
	actionCreateIssue = "create_issue"
	actionCloseIssue  = "close_issue"

	trackerGitHub = "github"
	trackerJira   = "jira"
)

var issueActions = []string{actionCreateIssue, actionCloseIssue}

var (
	repoNameRE    = regexp.MustCompile(`^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$`)
	jiraProjectRE = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
	jiraIssueRE   = regexp.MustCompile(`^([A-Z][A-Z0-9_]*)-[0-9]+$`)
	teamRE        = regexp.MustCompile(`^team:[A-Za-z0-9._-]+$`)
)

// Owners는 소유 팀 파일이다. 없는 저장소, 프로젝트, 팀의 제안은 승인되지 않는다.
type Owners struct {
	JiraProjects map[string]string   `json:"jira_project_owners"` // 프로젝트 키 → 팀
	Repos        map[string]string   `json:"repo_owned_by"`       // <소유자>/<저장소> → 팀
	Members      map[string][]string `json:"team_members"`        // 팀 → 사람 ID
}

func (o Owners) check() error {
	for _, table := range []struct {
		name string
		key  *regexp.Regexp
		rows map[string]string
	}{
		{"jira_project_owners", jiraProjectRE, o.JiraProjects},
		{"repo_owned_by", repoNameRE, o.Repos},
	} {
		for key, team := range table.rows {
			if !table.key.MatchString(key) {
				return fmt.Errorf("%s의 키 %q 형식 오류", table.name, key)
			}
			if len(o.Members[team]) == 0 {
				return fmt.Errorf("%s의 %q가 가리키는 팀 %q의 구성원이 team_members에 없음", table.name, key, team)
			}
		}
	}
	for team, members := range o.Members {
		if !teamRE.MatchString(team) {
			return fmt.Errorf("team_members의 키 %q는 team:<slug>여야 함", team)
		}
		for _, who := range members {
			if err := checkPerson(who); err != nil {
				return fmt.Errorf("team_members %q의 값 %w", team, err)
			}
		}
	}
	return nil
}

// Issue는 온톨로지 Issue 객체에서 소유 팀을 찾는 데 쓰는 값이다.
type Issue struct {
	Tracker string // github, jira
	Key     string // Jira 이슈 키. 예: PROJ-12
	Repo    string // issue_in이 가리키는 저장소의 full_name. 링크가 없으면 빈 값
}

// IssueSource는 객체 ID로 Issue를 읽는다. 객체가 없으면 approval.ErrOwnerUnknown이다.
type IssueSource interface {
	Issue(ctx context.Context, id string) (Issue, error)
}

// ownerRoles는 next가 허용한 승인자가 이슈 대상의 소유 팀 구성원인지도 본다. 다른 액션은 next만 따른다.
type ownerRoles struct {
	next   approval.RoleChecker
	owners Owners
	issues IssueSource // nil이면 close_issue의 소유 팀을 찾지 못한다
	card   func(approval.Proposal) (signature.Card, error)
}

func (r ownerRoles) CheckApprover(ctx context.Context, p approval.Proposal, approver string) error {
	if err := r.next.CheckApprover(ctx, p, approver); err != nil {
		return err
	}
	if !slices.Contains(issueActions, p.Action) {
		return nil
	}
	team, err := r.ownerTeam(ctx, p)
	if err != nil {
		return err
	}
	if !slices.Contains(r.owners.Members[team], approver) {
		return approval.ErrNotAllowed
	}
	return nil
}

// ownerTeam은 이슈 대상의 소유 팀이다. 어느 단계든 값이 없으면 approval.ErrOwnerUnknown이다.
func (r ownerRoles) ownerTeam(ctx context.Context, p approval.Proposal) (string, error) {
	params, err := r.shownParams(p)
	if err != nil {
		return "", err
	}
	if p.Action == actionCloseIssue {
		return r.closeOwner(ctx, p.Target, params)
	}
	// 실행기는 container에 쓴다. 대상과 다르면 어느 쪽의 소유 팀인지 정할 수 없다.
	if params["container"] != p.Target {
		return "", approval.ErrOwnerUnknown
	}
	switch params["tracker"] {
	case trackerGitHub:
		return lookup(r.owners.Repos, p.Target)
	case trackerJira:
		return lookup(r.owners.JiraProjects, p.Target)
	}
	return "", approval.ErrOwnerUnknown
}

func (r ownerRoles) closeOwner(ctx context.Context, target string, params map[string]string) (string, error) {
	if r.issues == nil || params["issue"] != target {
		return "", approval.ErrOwnerUnknown
	}
	issue, err := r.issues.Issue(ctx, target)
	if err != nil {
		return "", err
	}
	switch issue.Tracker {
	case trackerGitHub:
		return lookup(r.owners.Repos, issue.Repo)
	case trackerJira:
		if m := jiraIssueRE.FindStringSubmatch(issue.Key); m != nil {
			return lookup(r.owners.JiraProjects, m[1])
		}
	}
	return "", approval.ErrOwnerUnknown
}

func lookup(owners map[string]string, key string) (string, error) {
	team, ok := owners[key]
	if !ok {
		return "", approval.ErrOwnerUnknown
	}
	return team, nil
}

// shownParams는 승인자가 본 카드의 문자열 인자다. 지금 읽은 인자가 카드와 다르면 ErrProposalChanged다.
func (r ownerRoles) shownParams(p approval.Proposal) (map[string]string, error) {
	c, err := r.card(p)
	if err != nil {
		return nil, err
	}
	sum, err := c.SHA256()
	if err != nil {
		return nil, err
	}
	if sum != p.CardSHA256 {
		return nil, approval.ErrProposalChanged
	}
	params := map[string]string{}
	for _, cp := range c.Action.Params {
		if v, ok := cp.Value.StringValue(); ok {
			params[cp.Name] = v
		}
	}
	return params, nil
}

// loadOwners는 소유 팀 파일을 읽는다. 이슈 액션이 있는데 파일이 없으면 오류다.
func loadOwners(path string, rules map[string]Rule) (Owners, error) {
	var o Owners
	if path == "" {
		for _, action := range issueActions {
			if _, ok := rules[action]; ok {
				return o, errors.New("APPROVAL_OWNERS_FILE 없음: " + action + "의 소유 팀을 찾을 수 없음")
			}
		}
		return o, nil
	}
	if err := readJSON(path, &o); err != nil {
		return o, err
	}
	if err := o.check(); err != nil {
		return o, fmt.Errorf("%s: %w", path, err)
	}
	return o, nil
}
