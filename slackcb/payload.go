package slackcb

import (
	"encoding/json"
	"fmt"
	"net/url"

	"github.com/bot-loop/bot-approval/card"
)

// Decision은 버튼이 뜻하는 결정이다.
type Decision int

const (
	Approve Decision = iota + 1
	Reject
)

const (
	ActionApprove = card.ActionApprove
	ActionReject  = card.ActionReject
)

// Click은 검증을 통과한 버튼 클릭 하나다.
type Click struct {
	ProposalID string
	CardSHA256 string // 누른 카드의 해시
	Decision   Decision
	TeamID     string // 조직 설치로 team이 null이면 user.team_id
	UserID     string
	DedupeKey  string // api_app_id/team/user/action_id/action_ts
	AppID      string // api_app_id
}

type blockActions struct {
	Type     string `json:"type"`
	APIAppID string `json:"api_app_id"`
	Team     *struct {
		ID string `json:"id"`
	} `json:"team"`
	User struct {
		ID     string `json:"id"`
		TeamID string `json:"team_id"`
	} `json:"user"`
	Actions []struct {
		ActionID string `json:"action_id"`
		Value    string `json:"value"`
		ActionTS string `json:"action_ts"`
	} `json:"actions"`
}

func badPayload(reason string) error {
	return fmt.Errorf("%w: %s", ErrBadPayload, reason)
}

// ParseBlockAction은 서명을 통과한 본문에서 클릭 하나를 꺼낸다.
func ParseBlockAction(body []byte) (Click, error) {
	form, err := url.ParseQuery(string(body))
	if err != nil {
		return Click{}, badPayload("본문이 form이 아님")
	}
	vals := form["payload"]
	if len(vals) != 1 {
		return Click{}, badPayload("payload가 하나가 아님")
	}
	return ParseInteraction([]byte(vals[0]))
}

// ParseInteraction은 block_actions payload JSON에서 클릭 하나를 꺼낸다. 보낸 쪽 확인은 호출자 몫이다.
func ParseInteraction(payload []byte) (Click, error) {
	var p blockActions
	if err := json.Unmarshal(payload, &p); err != nil {
		return Click{}, badPayload("JSON 해석 실패")
	}
	if p.Type != "block_actions" {
		return Click{}, badPayload("block_actions가 아님")
	}
	if len(p.Actions) != 1 {
		return Click{}, badPayload("actions가 하나가 아님")
	}
	a := p.Actions[0]
	var d Decision
	switch a.ActionID {
	case ActionApprove:
		d = Approve
	case ActionReject:
		d = Reject
	default:
		return Click{}, badPayload("모르는 action_id")
	}
	cardSHA256, proposalID, err := card.ParseButtonValue(a.Value)
	if err != nil {
		return Click{}, badPayload("value 형식 오류")
	}
	if p.User.ID == "" || a.ActionTS == "" || p.APIAppID == "" {
		return Click{}, badPayload("user.id, action_ts, api_app_id 중 빈 값")
	}
	team := p.User.TeamID
	if p.Team != nil && p.Team.ID != "" {
		team = p.Team.ID
	}
	if team == "" {
		return Click{}, badPayload("팀 ID 없음")
	}
	return Click{
		ProposalID: proposalID,
		CardSHA256: cardSHA256,
		Decision:   d,
		TeamID:     team,
		UserID:     p.User.ID,
		DedupeKey:  p.APIAppID + "/" + team + "/" + p.User.ID + "/" + a.ActionID + "/" + a.ActionTS,
		AppID:      p.APIAppID,
	}, nil
}
