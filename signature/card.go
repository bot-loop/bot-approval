package signature

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
)

// 승인 카드의 정규 표현과 해시. 바이트 규칙은 bot-guard `docs/design/tasks/bg-v2x.md` 「카드 정규 표현」.

// CardTemplate은 카드에 담는 값, 키 순서, 화면 문구·배치의 판 번호다. 하나라도 바꾸면 올린다.
const CardTemplate = 1

// CardDomain은 카드 해시 앞에 붙는 도메인 접두사다.
const CardDomain = "bot-loop/approval-card\x00"

var (
	ErrCard      = errors.New("카드를 만들 수 없는 파라미터")
	ErrActionDef = errors.New("액션 정의 오류")
)

// ParamDef는 정의의 parameters[] 하나다. Type은 해석하지 않고 카드에 그대로 담는다.
type ParamDef struct{ Name, Type string }

// ActionDef는 카드를 만드는 데 쓰는 액션 유형 정의다.
type ActionDef struct {
	Action, Version, Description string
	Risk                         string
	RevertKind, RevertAction     string
	Params                       []ParamDef
}

type actionKey struct{ action, version string }

// ActionDefs는 검사를 통과한 정의만 담는다. 영값은 비어 있다.
type ActionDefs struct{ m map[actionKey]ActionDef }

// NewActionDefs는 정의를 검사해 담는다. 하나라도 틀리면 전체를 만들지 않고 ErrActionDef를 돌려준다.
func NewActionDefs(defs ...ActionDef) (ActionDefs, error) {
	m := make(map[actionKey]ActionDef, len(defs))
	for _, d := range defs {
		field := d.invalidField()
		k := actionKey{d.Action, d.Version}
		if _, dup := m[k]; field == "" && dup {
			field = "duplicate"
		}
		if field != "" {
			return ActionDefs{}, fmt.Errorf("%w: %q의 %s", ErrActionDef, d.Action, field)
		}
		d.Params = slices.Clone(d.Params)
		m[k] = d
	}
	return ActionDefs{m}, nil
}

// Get은 (action, version)의 정의를 돌려준다.
func (a ActionDefs) Get(action, version string) (ActionDef, bool) {
	d, ok := a.m[actionKey{action, version}]
	d.Params = slices.Clone(d.Params)
	return d, ok
}

// invalidField는 어긴 필드 이름이다. 없으면 빈 문자열.
func (d ActionDef) invalidField() string {
	needsAction := d.RevertKind == "action" || d.RevertKind == "action_and_expiry"
	switch {
	case !nameRE.MatchString(d.Action):
		return "action"
	case !isHex(d.Version, 16):
		return "version"
	case d.Description == "" || len(d.Description) > 512 || hasControl(d.Description):
		return "description"
	case d.Risk != "low" && d.Risk != "medium" && d.Risk != "high":
		return "risk"
	case !needsAction && d.RevertKind != "none" && d.RevertKind != "expiry":
		return "revert_kind"
	case needsAction && !nameRE.MatchString(d.RevertAction), !needsAction && d.RevertAction != "":
		return "revert_action"
	case len(d.Params) > maxParams:
		return "params"
	}
	seen := make(map[string]bool, len(d.Params))
	for _, p := range d.Params {
		if !nameRE.MatchString(p.Name) || !nameRE.MatchString(p.Type) || seen[p.Name] {
			return "params"
		}
		seen[p.Name] = true
	}
	return ""
}

// CardInput은 정의 밖에서 오는 카드의 값이다. Reason만 봇이 쓴다.
type CardInput struct {
	Target, BoundSHA, Reason string
	Params                   Params
	Attachments              []Attachment
}

// 아래 구조체는 필드 선언 순서가 정규 표현의 키 순서다.

// Card는 승인자에게 보여 주는 값이다. 화면은 이 값에서 만든다.
type Card struct {
	Template  int64         `json:"template"`
	Action    CardAction    `json:"action"`
	Untrusted CardUntrusted `json:"untrusted"`
}

// CardAction은 플랫폼이 정의와 제안 값으로 채우는 동작 영역이다.
type CardAction struct {
	ID           string       `json:"id"`
	Version      string       `json:"version"`
	Description  string       `json:"description"`
	Risk         string       `json:"risk"`
	RevertKind   string       `json:"revert_kind"`
	RevertAction string       `json:"revert_action"`
	Target       string       `json:"target"`
	BoundSHA     string       `json:"bound_sha"`
	Params       []CardParam  `json:"params"`
	Attachments  []Attachment `json:"attachments"`
}

// CardParam은 정의의 타입 이름을 붙인 파라미터 값이다.
type CardParam struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value Param  `json:"value"`
}

// CardUntrusted는 봇이 쓴 값이다.
type CardUntrusted struct {
	Reason string `json:"reason"`
}

// NewCard는 정의 순서로 파라미터를 놓아 카드를 만든다. 정의에 없거나 겹치는 파라미터가 있으면 ErrCard다.
// 승인자가 보지 못한 값을 카드에서 조용히 빼지 않는다.
func NewCard(def ActionDef, in CardInput) (Card, error) {
	given := make(map[string]Param, len(in.Params))
	for _, p := range in.Params {
		if _, dup := given[p.name]; dup {
			return Card{}, fmt.Errorf("%w: %q 중복", ErrCard, p.name)
		}
		given[p.name] = p
	}
	params := make([]CardParam, 0, len(given))
	for _, d := range def.Params {
		if p, ok := given[d.Name]; ok {
			params = append(params, CardParam{Name: d.Name, Type: d.Type, Value: p})
			delete(given, d.Name)
		}
	}
	for _, p := range in.Params {
		if _, left := given[p.name]; left {
			return Card{}, fmt.Errorf("%w: %q는 정의에 없음", ErrCard, p.name)
		}
	}
	return Card{
		Template: CardTemplate,
		Action: CardAction{
			ID: def.Action, Version: def.Version, Description: def.Description, Risk: def.Risk,
			RevertKind: def.RevertKind, RevertAction: def.RevertAction,
			Target: in.Target, BoundSHA: in.BoundSHA, Params: params, Attachments: slices.Clone(in.Attachments),
		},
		Untrusted: CardUntrusted{Reason: in.Reason},
	}, nil
}

// Canonical은 해시를 계산하는 바이트다. UTF-8이 아닌 문자열은 오류다.
func (c Card) Canonical() ([]byte, error) {
	return json.Marshal(c)
}

// SHA256은 CardDomain을 붙인 정규 표현의 해시(소문자 16진 64자)다.
func (c Card) SHA256() (string, error) {
	raw, err := c.Canonical()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(append([]byte(CardDomain), raw...))
	return hex.EncodeToString(sum[:]), nil
}
