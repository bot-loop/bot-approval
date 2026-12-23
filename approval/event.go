package approval

import (
	"context"
	"errors"
	"time"
)

// EventKind는 게이트가 기록기에 알리는 사건 종류다.
type EventKind string

const (
	EventProposed EventKind = "proposed" // Propose 성공
	EventApproval EventKind = "approval" // 승인이 기록됨. 수가 모자라거나 실행 직전
	EventExecuted EventKind = "executed" // 선점 뒤 Check·Run 성공
	EventFailed   EventKind = "failed"   // 선점 뒤 Check, Run 또는 서명 실패
	EventSigned   EventKind = "signed"   // 선점 뒤 승인 문서 발급 성공
	EventRejected EventKind = "rejected" // Reject 성공
	EventRefused  EventKind = "refused"  // Approve·Reject가 게이트 검사로 거부됨
)

// Event는 제안 하나에 일어난 일 한 건이다.
type Event struct {
	Kind      EventKind
	Proposal  Proposal
	Actor     string // 누른 사람. proposed면 RequestedBy
	Approvals int
	Start     time.Time
	End       time.Time // executed·failed는 Check 시작부터 Run 끝까지, 나머지는 Start와 같음
	Err       error     // refused·failed의 원인
}

// Recorder는 게이트의 사건을 받는다. 오류를 돌려주지 않는다. 기록 실패가
// 승인·실행 결과를 바꾸면 안 되므로 구현체가 자기 방식으로 보고한다.
type Recorder interface {
	Record(ctx context.Context, e Event)
}

// Issuer는 승인 수가 찬 제안에 서명한 승인 문서를 만든다. rec은 선점 직후의 제안 상태다.
// 구현은 거절·만료·실행됨 제안과 승인 수가 모자란 제안을 거부해야 한다.
type Issuer interface {
	Issue(rec Record, now time.Time) ([]byte, error)
}

// WithIssuer는 게이트에 발급기를 단다. 발급기가 있으면 승인 수가 찬 제안에서 핸들러의 Run을 부르지 않고
// 서명한 승인 문서를 `Result.Envelope`로 돌려준다. 실행 직전 인자 검사(Check)는 서명 전에 그대로 한다.
func (g *Gate) WithIssuer(i Issuer) *Gate {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.issuer = i
	return g
}

func (g *Gate) getIssuer() Issuer {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.issuer
}

// WithRecorder는 게이트에 기록기를 단다. 기록기가 있으면 Propose가 TraceParent 없는 제안을 거부한다.
// 기록기 호출은 게이트의 잠금 밖에서 한다.
func (g *Gate) WithRecorder(r Recorder) *Gate {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.recorder = r
	return g
}

func (g *Gate) getRecorder() Recorder {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.recorder
}

func (g *Gate) emit(ctx context.Context, e Event) {
	if r := g.getRecorder(); r != nil {
		r.Record(ctx, e)
	}
}

// refusal은 게이트가 정해진 대로 거부한 오류인지 본다. 저장소 입출력 오류는 거부가 아니다.
func refusal(err error) bool {
	for _, target := range []error{
		ErrNotAllowed, ErrSelfApproval, ErrSHAMismatch, ErrExpired,
		ErrDuplicateClick, ErrAlreadyExecuted, ErrRejected, ErrUnknownAction, ErrCardMismatch,
		ErrRoleUnavailable,
	} {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}

// refusalCodes는 거부 오류를 밖에 남길 코드로 바꾼다. 오류 문구에는 SHA 같은 값이 섞이므로 코드만 남긴다.
var refusalCodes = []struct {
	err  error
	code string
}{
	{ErrSelfApproval, "self_approval"},
	{ErrOwnerUnknown, "owner_unknown"}, // ErrNotAllowed를 감싸므로 먼저 본다
	{ErrNotAllowed, "not_allowed"},
	{ErrSHAMismatch, "sha_mismatch"},
	{ErrDuplicateClick, "duplicate_click"},
	{ErrAlreadyExecuted, "already_executed"},
	{ErrRejected, "rejected"},
	{ErrCardMismatch, "card_mismatch"},
	{ErrRoleUnavailable, "role_unavailable"},
	{ErrExpired, "expired"},
}

// RefusalCode는 거부 오류의 코드다. 표에 없으면 "other"다.
func RefusalCode(err error) string {
	for _, rc := range refusalCodes {
		if errors.Is(err, rc.err) {
			return rc.code
		}
	}
	return "other"
}
