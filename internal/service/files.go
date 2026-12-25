package service

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/bot-loop/bot-approval/approval"
	"github.com/bot-loop/bot-approval/signature"
)

const (
	personPrefix    = "person:"
	maxMinApprovals = 16 // 승인 문서의 승인자 상한
	highRiskMinimum = 2
	riskHighKeyword = "high"
)

// Rule은 액션 하나의 승인 조건이다.
type Rule struct {
	MinApprovals int      `json:"min_approvals"`
	Approvers    []string `json:"approvers"`
}

// Files는 설정 파일을 검사한 결과다.
type Files struct {
	Actions signature.ActionDefs
	Rules   map[string]Rule   // 액션 이름 → 승인 조건
	Users   map[string]string // <팀 ID>/<사용자 ID> → 사람 ID
	Owners  Owners
}

type actionFile struct {
	Action       string `json:"action"`
	Version      string `json:"version"`
	Description  string `json:"description"`
	Risk         string `json:"risk"`
	RevertKind   string `json:"revert_kind"`
	RevertAction string `json:"revert_action"`
	Params       []struct {
		Name string `json:"name"`
		Type string `json:"type"`
	} `json:"params"`
}

// readJSON은 모르는 필드와 중복 키를 거부하고 읽는다.
func readJSON(path string, out any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, out, json.RejectUnknownMembers(true)); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// checkPerson은 id가 person:<id> 모양이고 승인 문서의 승인자 규칙에 맞는지 본다.
func checkPerson(id string) error {
	if !strings.HasPrefix(id, personPrefix) || len(id) == len(personPrefix) {
		return fmt.Errorf("%q는 %s<id>여야 함", id, personPrefix)
	}
	if err := signature.CheckApproverName(id); err != nil {
		return fmt.Errorf("%q: %w", id, err)
	}
	return nil
}

// LoadFiles는 액션, 규칙, 사용자, 소유 팀 파일을 읽고 서로 맞는지 검사한다.
// 소유 팀 파일은 이슈 액션이 없을 때만 비울 수 있다.
func LoadFiles(actionsPath, rulesPath, usersPath, ownersPath string) (Files, error) {
	var actions []actionFile
	if err := readJSON(actionsPath, &actions); err != nil {
		return Files{}, err
	}
	if len(actions) == 0 {
		return Files{}, fmt.Errorf("%s: 액션 정의가 없음", actionsPath)
	}
	defs := make([]signature.ActionDef, len(actions))
	highRisk := map[string]bool{} // 액션 이름 → 한 판이라도 high
	for i, a := range actions {
		defs[i] = signature.ActionDef{
			Action: a.Action, Version: a.Version, Description: a.Description, Risk: a.Risk,
			RevertKind: a.RevertKind, RevertAction: a.RevertAction,
		}
		for _, p := range a.Params {
			defs[i].Params = append(defs[i].Params, signature.ParamDef{Name: p.Name, Type: p.Type})
		}
		highRisk[a.Action] = highRisk[a.Action] || a.Risk == riskHighKeyword
	}
	f := Files{}
	var err error
	if f.Actions, err = signature.NewActionDefs(defs...); err != nil {
		return Files{}, fmt.Errorf("%s: %w", actionsPath, err)
	}
	if err := readJSON(rulesPath, &f.Rules); err != nil {
		return Files{}, err
	}
	if err := checkRules(f.Rules, highRisk); err != nil {
		return Files{}, fmt.Errorf("%s: %w", rulesPath, err)
	}
	if err := readJSON(usersPath, &f.Users); err != nil {
		return Files{}, err
	}
	for slackID, person := range f.Users {
		if err := checkPerson(person); err != nil {
			return Files{}, fmt.Errorf("%s: %q의 값 %w", usersPath, slackID, err)
		}
	}
	if f.Owners, err = loadOwners(ownersPath, f.Rules); err != nil {
		return Files{}, err
	}
	return f, nil
}

func checkRules(rules map[string]Rule, highRisk map[string]bool) error {
	for action := range highRisk {
		if _, ok := rules[action]; !ok {
			return fmt.Errorf("액션 %q의 규칙이 없음", action)
		}
	}
	for action, r := range rules {
		high, known := highRisk[action]
		switch {
		case !known:
			return fmt.Errorf("액션 파일에 없는 %q의 규칙", action)
		case r.MinApprovals < 1 || r.MinApprovals > maxMinApprovals:
			return fmt.Errorf("%q의 min_approvals는 1~%d", action, maxMinApprovals)
		case high && r.MinApprovals < highRiskMinimum:
			return fmt.Errorf("%q는 risk high라 min_approvals가 %d 이상이어야 함", action, highRiskMinimum)
		case len(r.Approvers) < r.MinApprovals:
			return fmt.Errorf("%q의 approvers가 min_approvals보다 적음", action)
		}
		for i, who := range r.Approvers {
			if err := checkPerson(who); err != nil {
				return fmt.Errorf("%q의 approvers %w", action, err)
			}
			if slices.Contains(r.Approvers[:i], who) {
				return fmt.Errorf("%q의 approvers에 %q가 두 번 있음", action, who)
			}
		}
	}
	return nil
}

// fileRoles는 규칙 파일의 명단으로 승인 권한을 판단한다.
type fileRoles map[string]Rule

func (f fileRoles) CheckApprover(_ context.Context, p approval.Proposal, approver string) error {
	if !slices.Contains(f[p.Action].Approvers, approver) {
		return approval.ErrNotAllowed
	}
	return nil
}

// OrderParams는 src의 인자를 액션 정의의 파라미터 순서로 다시 놓는다. 원본이 JSON 객체의 순서를
// 지키지 않아도 승인 문서의 키 순서가 정의와 같다. 정의에 없는 이름은 뒤에 남겨 카드 생성이 거부하게 한다.
func (f Files) OrderParams(src signature.ActionSource) signature.ActionSource {
	return func(rec approval.Record) (signature.ActionDetail, error) {
		d, err := src(rec)
		if err != nil {
			return d, err
		}
		def, ok := f.Actions.Get(rec.Proposal.Action, d.TypeVersion)
		if !ok {
			return d, nil // 정의가 없으면 서명자가 거부한다
		}
		rank := func(p signature.Param) int {
			i := slices.IndexFunc(def.Params, func(pd signature.ParamDef) bool { return pd.Name == p.Name() })
			if i < 0 {
				return len(def.Params)
			}
			return i
		}
		d.Params = slices.Clone(d.Params)
		slices.SortStableFunc(d.Params, func(a, b signature.Param) int { return rank(a) - rank(b) })
		return d, nil
	}
}
