package signature

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Payload는 서명 대상 바이트를 해석한 JSON 객체다. 규칙은 docs/approval-v2.md를 따른다.
// 필드 순서가 곧 직렬화 순서이며 공유 벡터와 같다.
type Payload struct {
	ProposalID        string       `json:"proposal_id"`
	Action            string       `json:"action"`
	Target            string       `json:"target"`
	Reason            string       `json:"reason"`
	BoundSHA          string       `json:"bound_sha"`
	Approvers         []string     `json:"approvers"`
	ApprovedAt        int64        `json:"approved_at"`
	ExpiresAt         int64        `json:"expires_at"`
	Nonce             string       `json:"nonce"`
	TraceParent       string       `json:"traceparent"`
	ActionTypeVersion string       `json:"action_type_version"`
	Params            Params       `json:"params"`
	Attachments       []Attachment `json:"attachments"`
	CardTemplate      int64        `json:"card_template"`
	CardSHA256        string       `json:"card_sha256"`
}

// ErrInvalidPayload는 검증기가 거부할 payload라서 서명하지 않았다는 오류다.
var ErrInvalidPayload = errors.New("승인 문서 필드 규칙 위반")

// 필드 규칙의 상한. bot-guard 검증기와 같다.
const (
	maxParams          = 32
	maxParamString     = 8192
	maxListItems       = 32
	maxListItemBytes   = 1024
	maxSafeInt         = 1<<53 - 1 // RFC 8259 6절의 상호 운용 범위
	maxAttachments     = 8
	maxAttachmentBytes = 1 << 20
)

var (
	nameRE        = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`) // action과 파라미터 이름
	hexRE         = regexp.MustCompile(`^[0-9a-f]+$`)
	traceparentRE = regexp.MustCompile(`^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$`)
	fileNameRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
)

func hasControl(s string) bool {
	return !utf8.ValidString(s) || strings.IndexFunc(s, unicode.IsControl) >= 0
}

func isHex(s string, n int) bool { return len(s) == n && hexRE.MatchString(s) }

// violation은 처음 어긴 필드 규칙이다. 코드는 bot-guard의 field·reason과 같다.
type violation struct{ field, reason string }

// approverReason은 승인자 이름 하나가 어긴 규칙의 사유다. 맞으면 빈 문자열이다.
func approverReason(who string) string {
	switch {
	case who == "" || len(who) > 128 || hasControl(who):
		return "length_or_control"
	case strings.Contains(who, ","): // 실행 기록의 bot.approved_by가 이름을 쉼표로 이어 적는다
		return "comma"
	}
	return ""
}

// CheckApproverName은 승인 문서에 넣을 수 없는 승인자 이름이면 ErrInvalidPayload를 돌려준다.
// 승인자 명단을 읽는 쪽이 서명 전에 같은 규칙으로 거르는 데 쓴다.
func CheckApproverName(who string) error {
	if reason := approverReason(who); reason != "" {
		return fmt.Errorf("%w: approvers %s", ErrInvalidPayload, reason)
	}
	return nil
}

// validate는 표 순서대로 검사해 첫 위반을 돌려준다. 발급과 검증이 함께 쓴다.
// maxTTLSecs는 검증기 설정의 max_ttl_secs다.
func (p Payload) validate(maxTTLSecs int64) *violation {
	switch {
	case p.ProposalID == "" || len(p.ProposalID) > 128 || hasControl(p.ProposalID):
		return &violation{"proposal_id", "length_or_control"}
	case !nameRE.MatchString(p.Action):
		return &violation{"action", "format"}
	case p.Target == "" || len(p.Target) > 1024 || hasControl(p.Target):
		return &violation{"target", "length_or_control"}
	case len(p.Reason) > 4096 || !utf8.ValidString(p.Reason):
		return &violation{"reason", "length"}
	case p.BoundSHA != "" && !isHex(p.BoundSHA, 40) && !isHex(p.BoundSHA, 64):
		return &violation{"bound_sha", "format"}
	case len(p.Approvers) == 0 || len(p.Approvers) > 16:
		return &violation{"approvers", "count"}
	}
	for _, who := range p.Approvers {
		if reason := approverReason(who); reason != "" {
			return &violation{"approvers", reason}
		}
	}
	// 이름 규칙을 모두 본 뒤 중복을 본다. bot-guard와 순서가 같아야 사유도 같다
	seen := make(map[string]bool, len(p.Approvers))
	for _, who := range p.Approvers {
		if seen[who] {
			return &violation{"approvers", "duplicate"}
		}
		seen[who] = true
	}
	switch {
	case p.ApprovedAt <= 0:
		return &violation{"approved_at", "not_positive"}
	case p.ExpiresAt <= p.ApprovedAt:
		return &violation{"expires_at", "not_after_approved_at"}
	case p.ExpiresAt-p.ApprovedAt > maxTTLSecs:
		return &violation{"expires_at", "exceeds_max_ttl"}
	case !isHex(p.Nonce, 32):
		return &violation{"nonce", "format"}
	case p.TraceParent != "" && !traceparentRE.MatchString(p.TraceParent):
		return &violation{"traceparent", "format"}
	case !isHex(p.ActionTypeVersion, 16):
		return &violation{"action_type_version", "format"}
	}
	if v := p.Params.validate(); v != nil {
		return v
	}
	if v := validateAttachments(p.Attachments); v != nil {
		return v
	}
	switch {
	case p.CardTemplate != CardTemplate:
		return &violation{"card_template", "unsupported"}
	case !isHex(p.CardSHA256, 64):
		return &violation{"card_sha256", "format"}
	}
	if !p.policyAllowed() {
		return &violation{"approvers", "policy"}
	}
	return nil
}

func (ps Params) validate() *violation {
	if len(ps) > maxParams {
		return &violation{"params", "count"}
	}
	seen := make(map[string]bool, len(ps))
	for _, p := range ps {
		switch {
		case !nameRE.MatchString(p.name):
			return &violation{"params", "name"}
		case seen[p.name]:
			return &violation{"params", "duplicate"}
		case p.isList:
			if v := validateList(p.list); v != nil {
				return v
			}
		case !p.isInt && (len(p.str) > maxParamString || !utf8.ValidString(p.str)):
			return &violation{"params", "length"}
		case p.isInt && (p.num < -maxSafeInt || p.num > maxSafeInt):
			return &violation{"params", "int_range"}
		}
		seen[p.name] = true
	}
	return nil
}

func validateList(items []string) *violation {
	if len(items) == 0 || len(items) > maxListItems {
		return &violation{"params", "list_count"}
	}
	seen := make(map[string]bool, len(items))
	for _, item := range items {
		switch {
		case item == "" || len(item) > maxListItemBytes || hasControl(item):
			return &violation{"params", "list_item"}
		case seen[item]:
			return &violation{"params", "list_duplicate"}
		}
		seen[item] = true
	}
	return nil
}

func validateAttachments(as []Attachment) *violation {
	if len(as) > maxAttachments {
		return &violation{"attachments", "count"}
	}
	seen := make(map[string]bool, len(as))
	for _, a := range as {
		switch {
		case !fileNameRE.MatchString(a.Name):
			return &violation{"attachments", "name"}
		case seen[a.Name]:
			return &violation{"attachments", "duplicate"}
		case !isHex(a.SHA256, 64):
			return &violation{"attachments", "sha256"}
		case a.Size < 1 || a.Size > maxAttachmentBytes:
			return &violation{"attachments", "size"}
		}
		seen[a.Name] = true
	}
	return nil
}

// marshal은 서명할 payload 바이트를 만든다. 공백 없는 JSON이고 `<`·`>`·`&`·U+2028을 이스케이프하지 않는다.
// nil인 params·attachments는 `{}`·`[]`가 된다.
func (p Payload) marshal() ([]byte, error) {
	return json.Marshal(p)
}
