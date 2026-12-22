package signature

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Payload는 서명 대상 바이트를 해석한 JSON 객체다. 필드와 규칙은 bot-guard README
// 「승인 문서 형식 v1」을 그대로 따른다. 필드 순서가 곧 직렬화 순서이며 기준 벡터와 같다.
type Payload struct {
	ProposalID  string   `json:"proposal_id"`
	Action      string   `json:"action"`
	Target      string   `json:"target"`
	Reason      string   `json:"reason"`
	BoundSHA    string   `json:"bound_sha"`
	Approvers   []string `json:"approvers"`
	ApprovedAt  int64    `json:"approved_at"`
	ExpiresAt   int64    `json:"expires_at"`
	Nonce       string   `json:"nonce"`
	TraceParent string   `json:"traceparent"`
}

// ErrInvalidPayload는 검증기가 거부할 payload라서 서명하지 않았다는 오류다.
var ErrInvalidPayload = errors.New("승인 문서 필드 규칙 위반")

var (
	actionRE      = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	hexRE         = regexp.MustCompile(`^[0-9a-f]+$`)
	traceparentRE = regexp.MustCompile(`^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$`)
)

func hasControl(s string) bool {
	return !utf8.ValidString(s) || strings.IndexFunc(s, unicode.IsControl) >= 0
}

func bad(field, reason string) error {
	return fmt.Errorf("%w: %s %s", ErrInvalidPayload, field, reason)
}

// validate는 검증기(bot-guard `approval::verify`)가 거부할 payload를 서명 전에 걸러낸다.
// maxTTLSecs는 검증기 설정의 max_ttl_secs다.
func (p Payload) validate(maxTTLSecs int64) error {
	switch {
	case p.ProposalID == "" || len(p.ProposalID) > 128 || hasControl(p.ProposalID):
		return bad("proposal_id", "길이 또는 제어 문자")
	case !actionRE.MatchString(p.Action):
		return bad("action", "형식")
	case p.Target == "" || len(p.Target) > 1024 || hasControl(p.Target):
		return bad("target", "길이 또는 제어 문자")
	case len(p.Reason) > 4096 || !utf8.ValidString(p.Reason):
		return bad("reason", "길이 또는 UTF-8")
	case p.BoundSHA != "" && (len(p.BoundSHA) != 40 && len(p.BoundSHA) != 64 || !hexRE.MatchString(p.BoundSHA)):
		return bad("bound_sha", "형식")
	case len(p.Approvers) == 0 || len(p.Approvers) > 16:
		return bad("approvers", "개수")
	}
	seen := make(map[string]bool, len(p.Approvers))
	for _, who := range p.Approvers {
		if who == "" || len(who) > 128 || hasControl(who) {
			return bad("approvers", "길이 또는 제어 문자")
		}
		if seen[who] {
			return bad("approvers", "중복")
		}
		seen[who] = true
	}
	switch {
	case p.ApprovedAt <= 0:
		return bad("approved_at", "양수가 아님")
	case p.ExpiresAt <= p.ApprovedAt:
		return bad("expires_at", "approved_at 이후가 아님")
	case p.ExpiresAt-p.ApprovedAt > maxTTLSecs:
		return bad("expires_at", "최대 유효 기간 초과")
	case len(p.Nonce) != 32 || !hexRE.MatchString(p.Nonce):
		return bad("nonce", "형식")
	case p.TraceParent != "" && !traceparentRE.MatchString(p.TraceParent):
		return bad("traceparent", "형식")
	}
	return nil
}

// marshal은 서명할 payload 바이트를 만든다. 공백 없는 JSON이고 `<`·`>`·`&`를 이스케이프하지 않는다.
func (p Payload) marshal() ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(p); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}
