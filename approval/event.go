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
	EventFailed   EventKind = "failed"   // 선점 뒤 Check 또는 Run 실패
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
		ErrDuplicateClick, ErrAlreadyExecuted, ErrRejected, ErrUnknownAction,
	} {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}
