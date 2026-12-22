package signature

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"time"
)

// 검증 실패 코드. 이름과 검사 순서는 bot-guard `ApprovalError::code()`와 같다.
const (
	codeTooLarge           = "too_large"
	codeMalformedEnvelope  = "malformed_envelope"
	codeUnsupportedVersion = "unsupported_version"
	codeUnknownKey         = "unknown_key"
	codeMalformedSignature = "malformed_signature"
	codeBadSignature       = "bad_signature"
	codeMalformedPayload   = "malformed_payload"
	codeInvalidField       = "invalid_field"
	codeNotYetValid        = "not_yet_valid"
	codeExpired            = "expired"
	codeTooFewApprovers    = "too_few_approvers"
	codeUnknownActionType  = "unknown_action_type"
	codeCardMismatch       = "card_mismatch"
)

// ErrBadVerifierConfig는 검증기 설정이 틀렸다는 오류다.
var ErrBadVerifierConfig = errors.New("검증기 설정 오류")

// VerifyError는 문서를 거부한 이유다. 호출자는 코드와 관계없이 실행하지 않는다.
type VerifyError struct {
	Code   string
	Field  string // invalid_field일 때만
	Reason string // invalid_field일 때만
}

func (e *VerifyError) Error() string {
	if e.Code == codeInvalidField {
		return fmt.Sprintf("승인 문서 검증 실패: %s %s %s", e.Code, e.Field, e.Reason)
	}
	return "승인 문서 검증 실패: " + e.Code
}

// VerifierConfig는 검증기 설정이다.
type VerifierConfig struct {
	// Keys는 key_id → base64url 무패딩 공개 키다. `approval-pubkey`가 출력한 키만 넣는다.
	// crypto/ed25519에는 약한(작은 위수) 키 검사가 없다.
	Keys         map[string]string
	MinApprovers int           // 1 이상
	MaxTTL       time.Duration // 1초 이상
	ClockSkew    time.Duration // 0 이상
	// Actions는 카드를 다시 만드는 정의다. 발급 쪽에서 받지 않고 따로 고정한다. 비어 있으면 모든 문서를 거부한다.
	Actions ActionDefs
}

// Verifier는 승인 문서 v2를 검증한다. nonce 1회 사용 확인과 첨부 바이트 비교는 호출자 몫이다.
type Verifier struct {
	keys         map[string]ed25519.PublicKey
	minApprovers int
	maxTTL       int64
	skew         int64
	actions      ActionDefs
}

// NewVerifier는 설정을 확인하고 검증기를 만든다.
func NewVerifier(cfg VerifierConfig) (*Verifier, error) {
	switch {
	case len(cfg.Keys) == 0:
		return nil, fmt.Errorf("%w: 키 없음", ErrBadVerifierConfig)
	case cfg.MinApprovers < 1:
		return nil, fmt.Errorf("%w: MinApprovers는 1 이상", ErrBadVerifierConfig)
	case cfg.MaxTTL < time.Second:
		return nil, fmt.Errorf("%w: MaxTTL은 1초 이상", ErrBadVerifierConfig)
	case cfg.ClockSkew < 0:
		return nil, fmt.Errorf("%w: ClockSkew는 0 이상", ErrBadVerifierConfig)
	}
	keys := make(map[string]ed25519.PublicKey, len(cfg.Keys))
	for id, encoded := range cfg.Keys {
		if !keyIDRE.MatchString(id) {
			return nil, fmt.Errorf("%w: %w", ErrBadVerifierConfig, ErrBadKeyID)
		}
		pub, err := decodeBase64(encoded)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: %s의 공개 키는 base64url 32바이트", ErrBadVerifierConfig, id)
		}
		keys[id] = pub
	}
	return &Verifier{
		keys:         keys,
		minApprovers: cfg.MinApprovers,
		maxTTL:       int64(cfg.MaxTTL / time.Second),
		skew:         int64(cfg.ClockSkew / time.Second),
		actions:      cfg.Actions,
	}, nil
}

// Verified는 검증을 통과한 문서다.
type Verified struct {
	Payload Payload
	KeyID   string
}

// decodeBase64는 무패딩 base64url만 받는다. encoding/base64는 줄바꿈을 건너뛰므로 따로 거부한다.
func decodeBase64(s string) ([]byte, error) {
	if strings.ContainsAny(s, "\r\n") {
		return nil, errors.New("base64url에 줄바꿈")
	}
	return base64.RawURLEncoding.Strict().DecodeString(s)
}

// decodeStrict는 모르는 필드, 중복 키, 대소문자가 다른 키, 뒤에 붙은 바이트를 거부한다.
func decodeStrict(data []byte, out any) error {
	return json.Unmarshal(data, out, json.RejectUnknownMembers(true))
}

var errMissingField = errors.New("없거나 null인 필드")

type envelopeWire struct {
	V       *integer `json:"v"`
	KeyID   *string  `json:"key_id"`
	Payload *string  `json:"payload"`
	Sig     *string  `json:"sig"`
}

func parseEnvelope(data []byte) (envelope, error) {
	var w envelopeWire
	if err := decodeStrict(data, &w); err != nil {
		return envelope{}, err
	}
	if w.V == nil || *w.V < 0 || w.KeyID == nil || w.Payload == nil || w.Sig == nil {
		return envelope{}, errMissingField
	}
	return envelope{V: int(*w.V), KeyID: *w.KeyID, Payload: *w.Payload, Sig: *w.Sig}, nil
}

// 포인터가 nil이면 필드가 없거나 null이다.
type payloadWire struct {
	ProposalID        *string            `json:"proposal_id"`
	Action            *string            `json:"action"`
	Target            *string            `json:"target"`
	Reason            *string            `json:"reason"`
	BoundSHA          *string            `json:"bound_sha"`
	Approvers         *[]*string         `json:"approvers"`
	ApprovedAt        *integer           `json:"approved_at"`
	ExpiresAt         *integer           `json:"expires_at"`
	Nonce             *string            `json:"nonce"`
	TraceParent       *string            `json:"traceparent"`
	ActionTypeVersion *string            `json:"action_type_version"`
	Params            *Params            `json:"params"`
	Attachments       *[]*attachmentWire `json:"attachments"`
	CardTemplate      *integer           `json:"card_template"`
	CardSHA256        *string            `json:"card_sha256"`
}

type attachmentWire struct {
	Name   *string  `json:"name"`
	SHA256 *string  `json:"sha256"`
	Size   *integer `json:"size"`
}

func parsePayload(data []byte) (Payload, error) {
	var w payloadWire
	if err := decodeStrict(data, &w); err != nil {
		return Payload{}, err
	}
	if w.ProposalID == nil || w.Action == nil || w.Target == nil || w.Reason == nil || w.BoundSHA == nil ||
		w.Approvers == nil || w.ApprovedAt == nil || w.ExpiresAt == nil || w.Nonce == nil || w.TraceParent == nil ||
		w.ActionTypeVersion == nil || w.Params == nil || w.Attachments == nil ||
		w.CardTemplate == nil || w.CardSHA256 == nil {
		return Payload{}, errMissingField
	}
	p := Payload{
		ProposalID: *w.ProposalID, Action: *w.Action, Target: *w.Target, Reason: *w.Reason, BoundSHA: *w.BoundSHA,
		Approvers:  make([]string, 0, len(*w.Approvers)),
		ApprovedAt: int64(*w.ApprovedAt), ExpiresAt: int64(*w.ExpiresAt), Nonce: *w.Nonce, TraceParent: *w.TraceParent,
		ActionTypeVersion: *w.ActionTypeVersion, Params: *w.Params,
		Attachments:  make([]Attachment, 0, len(*w.Attachments)),
		CardTemplate: int64(*w.CardTemplate), CardSHA256: *w.CardSHA256,
	}
	for _, who := range *w.Approvers {
		if who == nil {
			return Payload{}, errMissingField
		}
		p.Approvers = append(p.Approvers, *who)
	}
	for _, a := range *w.Attachments {
		if a == nil || a.Name == nil || a.SHA256 == nil || a.Size == nil {
			return Payload{}, errMissingField
		}
		p.Attachments = append(p.Attachments, Attachment{Name: *a.Name, SHA256: *a.SHA256, Size: int64(*a.Size)})
	}
	return p, nil
}

func reject(code string) (Verified, error) { return Verified{}, &VerifyError{Code: code} }

// matchesCard는 서명된 값과 정의로 다시 만든 카드의 해시가 card_sha256과 같은지 본다.
func (p Payload) matchesCard(def ActionDef) bool {
	c, err := NewCard(def, CardInput{
		Target: p.Target, BoundSHA: p.BoundSHA, Reason: p.Reason, Params: p.Params, Attachments: p.Attachments,
	})
	if err != nil {
		return false
	}
	c.Template = p.CardTemplate
	sum, err := c.SHA256()
	return err == nil && sum == p.CardSHA256
}

// Verify는 봉투를 검증한다. 서명을 확인하기 전에는 payload를 해석하지 않는다.
func (v *Verifier) Verify(data []byte, now time.Time) (Verified, error) {
	if len(data) > MaxEnvelopeBytes {
		return reject(codeTooLarge)
	}
	env, err := parseEnvelope(data)
	if err != nil {
		return reject(codeMalformedEnvelope)
	}
	if env.V != Version {
		return reject(codeUnsupportedVersion)
	}
	pub, ok := v.keys[env.KeyID]
	if !ok {
		return reject(codeUnknownKey)
	}
	sig, err := decodeBase64(env.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return reject(codeMalformedSignature)
	}
	raw, err := decodeBase64(env.Payload)
	if err != nil {
		return reject(codeMalformedEnvelope)
	}
	if !ed25519.Verify(pub, append([]byte(Domain), raw...), sig) {
		return reject(codeBadSignature)
	}
	p, err := parsePayload(raw)
	if err != nil {
		return reject(codeMalformedPayload)
	}
	if bad := p.validate(v.maxTTL); bad != nil {
		return Verified{}, &VerifyError{Code: codeInvalidField, Field: bad.field, Reason: bad.reason}
	}
	switch unix := now.Unix(); {
	case p.ApprovedAt > unix+v.skew:
		return reject(codeNotYetValid)
	case unix >= p.ExpiresAt:
		return reject(codeExpired)
	case len(p.Approvers) < v.minApprovers:
		return reject(codeTooFewApprovers)
	}
	def, ok := v.actions.Get(p.Action, p.ActionTypeVersion)
	if !ok {
		return reject(codeUnknownActionType)
	}
	if !p.matchesCard(def) {
		return reject(codeCardMismatch)
	}
	return Verified{Payload: p, KeyID: env.KeyID}, nil
}
