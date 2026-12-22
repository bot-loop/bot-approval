// Package signature는 승인 수가 찬 제안에 ed25519로 서명한 승인 문서(봉투) v2를 발급하고 검증한다.
//
// 형식은 bot-guard 검증기와 같고 docs/approval-v2.md에 적는다.
//   - 봉투: {"v":2,"key_id":...,"payload":<base64url 무패딩>,"sig":<base64url 무패딩 64바이트>}
//   - 서명 대상: "bot-loop/approval/v2\0" + payload 바이트. 정규화 JSON이 아니라 payload 바이트 그대로에 서명한다.
//   - 시각은 Unix 초 정수(UTC)
//
// 제안 해시 필드는 두지 않는다. 제안 필드 전체가 서명된 payload 안에 있다.
package signature

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"regexp"
	"time"

	"github.com/bot-loop/bot-approval/approval"
)

// Domain은 서명 대상 앞에 붙는 도메인 접두사다. 다른 용도의 서명을 승인으로 재사용하지 못하게 한다.
const Domain = "bot-loop/approval/v2\x00"

// Version은 봉투 형식 버전이다.
const Version = 2

// MaxEnvelopeBytes는 봉투 크기 상한이다. 검증기가 같은 값을 넘는 봉투를 거부한다.
const MaxEnvelopeBytes = 16 * 1024

var (
	ErrNotApproved = errors.New("승인 수가 차지 않았거나 서명할 수 없는 상태")
	ErrBadKeyID    = errors.New("key_id 형식 오류(영문·숫자·._- 1~64자)")
	ErrBadSeed     = errors.New("시드는 32바이트여야 함")
	ErrBadMaxTTL   = errors.New("MaxTTL은 1초 이상이어야 함")

	ErrEnvelopeTooLarge = errors.New("봉투가 크기 상한을 넘음")
	ErrNoActionDetail   = errors.New("액션 유형 버전과 인자를 얻지 못함")
)

var keyIDRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// ActionDetail은 제안에 고정된 액션 유형 버전과 인자다.
type ActionDetail struct {
	TypeVersion string
	Params      Params
	Attachments []Attachment
}

// ActionSource는 제안 하나의 ActionDetail을 돌려준다. 제안 뒤에 바뀐 값을 돌려주면 안 된다.
// context가 없으므로 네트워크를 쓰는 구현은 자체 타임아웃을 둔다.
type ActionSource func(rec approval.Record) (ActionDetail, error)

// Config는 서명자 설정이다.
type Config struct {
	// KeyID는 봉투에 적는 키 이름이다. bot-guard `guard.toml`의 `[[approval.keys]] id`와 같아야 한다.
	KeyID string
	// Seed는 ed25519 시드 32바이트다. SeedFromFile·SeedFromEnv로 읽는다.
	Seed []byte
	// MaxTTL은 검증기 설정 max_ttl_secs와 같거나 작아야 한다. 제안 기한이 더 길면 승인 시각 + MaxTTL로 줄인다.
	MaxTTL time.Duration
	// Random은 nonce 난수 원천이다. nil이면 crypto/rand.
	Random io.Reader
	// Action은 Issue·IssuePolicy가 문서에 넣을 인자를 읽는 곳이다. nil이면 두 함수가 ErrNoActionDetail을 낸다.
	Action ActionSource
	// Actions는 카드를 만드는 액션 유형 정의다. 비어 있으면 카드를 만들지 못해 발급도 실패한다.
	Actions ActionDefs
}

// Signer는 서명 키를 쥐고 승인 문서를 만든다. 키 값은 출력·오류에 나오지 않는다.
type Signer struct {
	keyID   string
	pub     ed25519.PublicKey
	sign    func(msg []byte) []byte // 비밀 키는 이 클로저 안에만 있어 구조체 복사·출력으로 새지 않는다
	maxTTL  int64
	random  io.Reader
	action  ActionSource
	actions ActionDefs
}

// New는 서명자를 만든다.
func New(cfg Config) (*Signer, error) {
	if !keyIDRE.MatchString(cfg.KeyID) {
		return nil, ErrBadKeyID
	}
	if len(cfg.Seed) != SeedSize {
		return nil, ErrBadSeed
	}
	if cfg.MaxTTL < time.Second {
		return nil, ErrBadMaxTTL
	}
	random := cfg.Random
	if random == nil {
		random = rand.Reader
	}
	key := ed25519.NewKeyFromSeed(cfg.Seed)
	return &Signer{
		keyID:   cfg.KeyID,
		pub:     key.Public().(ed25519.PublicKey),
		sign:    func(msg []byte) []byte { return ed25519.Sign(key, msg) },
		maxTTL:  int64(cfg.MaxTTL / time.Second),
		random:  random,
		action:  cfg.Action,
		actions: cfg.Actions,
	}, nil
}

// String·GoString은 비밀 키가 %v·%+v·%#v 출력에 섞이지 않게 한다.
func (s *Signer) String() string   { return "signature.Signer{key_id:" + s.keyID + "}" }
func (s *Signer) GoString() string { return s.String() }

// KeyID는 봉투에 적는 키 이름이다.
func (s *Signer) KeyID() string { return s.keyID }

// PublicKey는 bot-guard 설정에 넣을 공개 키(base64url 무패딩 32바이트)다.
func (s *Signer) PublicKey() string {
	return base64.RawURLEncoding.EncodeToString(s.pub)
}

// GuardConfigKey는 bot-guard `guard.toml`에 붙여 넣을 `[[approval.keys]]` 조각이다.
func (s *Signer) GuardConfigKey() string {
	return fmt.Sprintf("[[approval.keys]]\nid = %q\npublic_key = %q\n", s.keyID, s.PublicKey())
}

type envelope struct {
	V       int    `json:"v"`
	KeyID   string `json:"key_id"`
	Payload string `json:"payload"`
	Sig     string `json:"sig"`
}

// signBytes는 payload 바이트에 도메인 접두사를 붙여 서명한 봉투를 만든다.
func (s *Signer) signBytes(payload []byte) ([]byte, error) {
	sig := s.sign(append([]byte(Domain), payload...))
	return json.Marshal(envelope{
		V:       Version,
		KeyID:   s.keyID,
		Payload: base64.RawURLEncoding.EncodeToString(payload),
		Sig:     base64.RawURLEncoding.EncodeToString(sig),
	})
}

// Sign은 필드 규칙을 확인한 뒤 payload에 서명한 봉투를 돌려준다. 검증기가 거부할 payload는 서명하지 않는다.
func (s *Signer) Sign(p Payload) ([]byte, error) {
	if bad := p.validate(s.maxTTL); bad != nil {
		return nil, fmt.Errorf("%w: %s %s", ErrInvalidPayload, bad.field, bad.reason)
	}
	raw, err := p.marshal()
	if err != nil {
		return nil, fmt.Errorf("payload 직렬화 실패: %w", err)
	}
	env, err := s.signBytes(raw)
	if err != nil {
		return nil, fmt.Errorf("봉투 직렬화 실패: %w", err)
	}
	if len(env) > MaxEnvelopeBytes {
		return nil, fmt.Errorf("%w: %d바이트", ErrEnvelopeTooLarge, len(env))
	}
	return env, nil
}

// signable은 제안 상태만 보고 서명할 수 없는 경우를 거른다.
func signable(rec approval.Record, now time.Time) error {
	switch {
	case rec.Rejected:
		return fmt.Errorf("%w: 거절된 제안", ErrNotApproved)
	case rec.Finished:
		return fmt.Errorf("%w: 이미 처리된 제안", ErrNotApproved)
	case !now.Before(rec.Proposal.ExpiresAt):
		return fmt.Errorf("%w: 기한 지남", ErrNotApproved)
	}
	return nil
}

// Card는 제안의 승인 카드를 만든다. 해시를 Proposal.CardSHA256에 넣어 게이트에 제안한다.
// 인자를 못 얻으면 ErrNoActionDetail, 정의가 없으면 ErrActionDef다.
func (s *Signer) Card(p approval.Proposal) (Card, error) {
	d, err := s.detail(approval.Record{Proposal: p})
	if err != nil {
		return Card{}, err
	}
	return s.card(p, d)
}

func (s *Signer) card(p approval.Proposal, d ActionDetail) (Card, error) {
	def, ok := s.actions.Get(p.Action, d.TypeVersion)
	if !ok {
		return Card{}, fmt.Errorf("%w: %q 버전 %q의 정의 없음", ErrActionDef, p.Action, d.TypeVersion)
	}
	return NewCard(def, CardInput{
		Target: p.Target, BoundSHA: p.BoundSHA, Reason: p.Reason, Params: d.Params, Attachments: d.Attachments,
	})
}

// matchCard는 서명하려는 값으로 다시 만든 카드가 승인자에게 보여 준 카드와 같은지 본다.
func (s *Signer) matchCard(p approval.Proposal, d ActionDetail) error {
	c, err := s.card(p, d)
	if err != nil {
		return err
	}
	sum, err := c.SHA256()
	if err != nil {
		return err
	}
	if sum != p.CardSHA256 {
		return approval.ErrCardMismatch
	}
	return nil
}

// Issue는 approval.Issuer 구현이다. 사람 승인 수가 찬 제안에만 서명한다.
// 거절됨·이미 실행됨(결과 기록까지 끝남)·만료·승인 수 부족이면 서명하지 않는다.
func (s *Signer) Issue(rec approval.Record, now time.Time) ([]byte, error) {
	if err := signable(rec, now); err != nil {
		return nil, err
	}
	if need := max(rec.Proposal.Required, 1); len(rec.Approvers) < need {
		return nil, fmt.Errorf("%w: 승인 %d명, 필요 %d명", ErrNotApproved, len(rec.Approvers), need)
	}
	// 사람 ID로 정책 승인을 흉내 내는 경로를 막는다.
	if hasPolicyApprover(rec.Approvers) {
		return nil, fmt.Errorf("%w: approvers policy", ErrInvalidPayload)
	}
	detail, err := s.detail(rec)
	if err != nil {
		return nil, err
	}
	if err := s.matchCard(rec.Proposal, detail); err != nil {
		return nil, err
	}
	return s.issue(rec.Proposal, rec.Approvers, detail, now)
}

// IssuePolicy는 사람 승인 없이 정책 승인 문서를 발급한다. 승인자는 `policy:<action>@<version>` 하나다.
// 언제 부를지는 게이트가 정한다. 허용 액션 밖이면 ErrInvalidPayload다.
func (s *Signer) IssuePolicy(rec approval.Record, now time.Time) ([]byte, error) {
	if err := signable(rec, now); err != nil {
		return nil, err
	}
	if len(rec.Approvers) > 0 || rec.Proposal.Required >= 2 {
		return nil, fmt.Errorf("%w: 사람 승인이 필요한 제안", ErrNotApproved)
	}
	detail, err := s.detail(rec)
	if err != nil {
		return nil, err
	}
	if err := s.matchCard(rec.Proposal, detail); err != nil {
		return nil, err
	}
	approvers := []string{PolicyApprover(rec.Proposal.Action, detail.TypeVersion)}
	return s.issue(rec.Proposal, approvers, detail, now)
}

func (s *Signer) detail(rec approval.Record) (ActionDetail, error) {
	if s.action == nil {
		return ActionDetail{}, ErrNoActionDetail
	}
	d, err := s.action(rec)
	if err != nil {
		return ActionDetail{}, fmt.Errorf("%w: %w", ErrNoActionDetail, err)
	}
	return d, nil
}

func (s *Signer) issue(p approval.Proposal, approvers []string, d ActionDetail, now time.Time) ([]byte, error) {
	nonce := make([]byte, 16)
	if _, err := io.ReadFull(s.random, nonce); err != nil {
		return nil, errors.New("nonce 생성 실패")
	}
	approvedAt := now.Unix()
	return s.Sign(Payload{
		ProposalID:        p.ID,
		Action:            p.Action,
		Target:            p.Target,
		Reason:            p.Reason,
		BoundSHA:          p.BoundSHA,
		Approvers:         approvers,
		ApprovedAt:        approvedAt,
		ExpiresAt:         min(p.ExpiresAt.Unix(), approvedAt+s.maxTTL),
		Nonce:             hex.EncodeToString(nonce),
		TraceParent:       p.TraceParent,
		ActionTypeVersion: d.TypeVersion,
		Params:            d.Params,
		Attachments:       d.Attachments,
		CardTemplate:      CardTemplate,
		CardSHA256:        p.CardSHA256,
	})
}
