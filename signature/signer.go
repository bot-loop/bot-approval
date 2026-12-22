// Package signature는 승인 수가 찬 제안에 ed25519로 서명한 승인 문서(봉투)를 발급한다.
//
// 형식의 단일 기준은 bot-guard의 Rust 검증기(`approval::verify`)와 README 「승인 문서 형식 v1」이다.
//   - 봉투: {"v":1,"key_id":...,"payload":<base64url 무패딩>,"sig":<base64url 무패딩 64바이트>}
//   - 서명 대상: "bot-loop/approval/v1\0" + payload 바이트. 정규화 JSON이 아니라 payload 바이트 그대로에 서명한다.
//   - 시각은 Unix 초 정수(UTC)
//
// 이슈 본문의 「제안 해시」는 두지 않는다. 제안 필드(action·target·reason·bound_sha) 전체가 서명된 payload 안에 있다.
package signature

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"time"

	"github.com/bot-loop/bot-approval/approval"
)

// Domain은 서명 대상 앞에 붙는 도메인 접두사다. 다른 용도의 서명을 승인으로 재사용하지 못하게 한다.
const Domain = "bot-loop/approval/v1\x00"

// Version은 봉투 형식 버전이다.
const Version = 1

var (
	ErrNotApproved = errors.New("승인 수가 차지 않았거나 서명할 수 없는 상태")
	ErrBadKeyID    = errors.New("key_id 형식 오류(영문·숫자·._- 1~64자)")
	ErrBadSeed     = errors.New("시드는 32바이트여야 함")
	ErrBadMaxTTL   = errors.New("MaxTTL은 1초 이상이어야 함")
)

var keyIDRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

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
}

// Signer는 서명 키를 쥐고 승인 문서를 만든다. 키 값은 출력·오류에 나오지 않는다.
type Signer struct {
	keyID  string
	pub    ed25519.PublicKey
	sign   func(msg []byte) []byte // 비밀 키는 이 클로저 안에만 있어 구조체 복사·출력으로 새지 않는다
	maxTTL int64
	random io.Reader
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
		keyID:  cfg.KeyID,
		pub:    key.Public().(ed25519.PublicKey),
		sign:   func(msg []byte) []byte { return ed25519.Sign(key, msg) },
		maxTTL: int64(cfg.MaxTTL / time.Second),
		random: random,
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
	if err := p.validate(s.maxTTL); err != nil {
		return nil, err
	}
	raw, err := p.marshal()
	if err != nil {
		return nil, fmt.Errorf("payload 직렬화 실패: %w", err)
	}
	return s.signBytes(raw)
}

// Issue는 approval.Issuer 구현이다. 승인 수가 찬 제안에만 서명한다.
// 거절됨·이미 실행됨(결과 기록까지 끝남)·만료·승인 수 부족이면 서명하지 않는다.
func (s *Signer) Issue(rec approval.Record, now time.Time) ([]byte, error) {
	p := rec.Proposal
	switch {
	case rec.Rejected:
		return nil, fmt.Errorf("%w: 거절된 제안", ErrNotApproved)
	case rec.Finished:
		return nil, fmt.Errorf("%w: 이미 처리된 제안", ErrNotApproved)
	case !now.Before(p.ExpiresAt):
		return nil, fmt.Errorf("%w: 기한 지남", ErrNotApproved)
	case len(rec.Approvers) < max(p.Required, 1):
		return nil, fmt.Errorf("%w: 승인 %d명, 필요 %d명", ErrNotApproved, len(rec.Approvers), max(p.Required, 1))
	}
	nonce := make([]byte, 16)
	if _, err := io.ReadFull(s.random, nonce); err != nil {
		return nil, errors.New("nonce 생성 실패")
	}
	approvedAt := now.Unix()
	return s.Sign(Payload{
		ProposalID:  p.ID,
		Action:      p.Action,
		Target:      p.Target,
		Reason:      p.Reason,
		BoundSHA:    p.BoundSHA,
		Approvers:   append([]string(nil), rec.Approvers...),
		ApprovedAt:  approvedAt,
		ExpiresAt:   min(p.ExpiresAt.Unix(), approvedAt+s.maxTTL),
		Nonce:       hex.EncodeToString(nonce),
		TraceParent: p.TraceParent,
	})
}
