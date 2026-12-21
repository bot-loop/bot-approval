// Package approval은 버튼 콜백 뒤의 게이트다. 봇은 제안만 만들고, 실제 변경은
// 사람이 누른 뒤 이 게이트를 통과한 경우에만 등록된 핸들러가 한 번 실행한다.
//
// 게이트가 지키는 것:
//   - 승인자 재확인: 카드를 만든 시점이 아니라 누른 시점에 허용 목록을 다시 본다.
//   - 자기 승인 금지: 제안을 요청한 사람은 승인할 수 없다.
//   - 커밋 SHA 묶기: 승인은 제안이 만들어진 커밋에만 유효하다. 그 사이 대상이 바뀌면 무효.
//   - 만료: 기한이 지난 제안은 승인할 수 없다.
//   - N인 승인: 서로 다른 승인자가 정해진 수만큼 눌러야 한다.
//   - 1회 실행: 같은 제안은 한 번만 실행한다. 실패해도 다시 실행하지 않고 새 제안을 만들게 한다.
//   - 인자 재검증: 핸들러 등록 시 넣은 검사기가 실행 직전에 대상 값을 다시 본다.
package approval

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

var (
	ErrUnknownProposal  = errors.New("없는 제안")
	ErrUnknownAction    = errors.New("등록되지 않은 행동")
	ErrNotAllowed       = errors.New("승인 권한 없음")
	ErrSelfApproval     = errors.New("요청한 사람은 승인할 수 없음")
	ErrSHAMismatch      = errors.New("승인한 커밋과 지금 커밋이 다름")
	ErrExpired          = errors.New("제안 기한 지남")
	ErrDuplicateClick   = errors.New("같은 사람이 이미 승인함")
	ErrAlreadyExecuted  = errors.New("이미 실행된 제안")
	ErrRejected         = errors.New("거절된 제안")
	ErrInvalidArguments = errors.New("실행 직전 인자 검사 실패")
)

// Proposal은 봇이 낸 변경 제안이다.
type Proposal struct {
	ID          string
	Action      string // 버튼 이름. 핸들러를 고르는 키
	Target      string
	Reason      string
	RequestedBy string // 원래 요청한 사람(bot.on_behalf_of)
	BoundSHA    string // 제안이 근거로 삼은 커밋. 없으면 빈 문자열
	ExpiresAt   time.Time
	Required    int // 필요한 서로 다른 승인자 수. 0이면 1
}

// Handler는 등록된 행동 하나다. Check는 실행 직전 인자 검사, Run은 실제 변경이다.
type Handler struct {
	Approvers func(approver string) bool
	Check     func(target string) error
	Run       func(target string) error
}

type state struct {
	p        Proposal
	approved map[string]bool
	rejected bool
	executed bool
	runErr   error
}

// Gate는 제안과 승인 상태를 들고 있다. 운영에서는 Store를 DB로 바꾼다.
type Gate struct {
	mu       sync.Mutex
	handlers map[string]Handler
	props    map[string]*state
	now      func() time.Time
}

// New는 빈 게이트를 만든다. now가 nil이면 time.Now를 쓴다.
func New(now func() time.Time) *Gate {
	if now == nil {
		now = time.Now
	}
	return &Gate{handlers: map[string]Handler{}, props: map[string]*state{}, now: now}
}

// Register는 버튼 이름에 핸들러를 붙인다.
func (g *Gate) Register(action string, h Handler) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.handlers[action] = h
}

// Propose는 봇의 제안을 받아 둔다. 등록되지 않은 행동은 받지 않는다.
func (g *Gate) Propose(p Proposal) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, ok := g.handlers[p.Action]; !ok {
		return fmt.Errorf("%w: %s", ErrUnknownAction, p.Action)
	}
	if p.Required <= 0 {
		p.Required = 1
	}
	g.props[p.ID] = &state{p: p, approved: map[string]bool{}}
	return nil
}

// Result는 승인 클릭 한 번의 결과다.
type Result struct {
	Executed  bool // 이번 클릭으로 실행됐나
	Approvals int  // 지금까지 모인 승인 수
	Required  int
}

// Approve는 승인 버튼 콜백이다. currentSHA는 콜백 시점에 다시 읽은 대상 커밋이다.
// 승인 수가 채워지면 그 자리에서 한 번 실행한다.
func (g *Gate) Approve(id, approver, currentSHA string) (Result, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	st, ok := g.props[id]
	if !ok {
		return Result{}, ErrUnknownProposal
	}
	res := Result{Approvals: len(st.approved), Required: st.p.Required}
	switch {
	case st.executed:
		return res, ErrAlreadyExecuted
	case st.rejected:
		return res, ErrRejected
	case !g.now().Before(st.p.ExpiresAt):
		return res, ErrExpired
	case st.p.BoundSHA != "" && st.p.BoundSHA != currentSHA:
		return res, fmt.Errorf("%w: 승인 대상 %s, 지금 %s", ErrSHAMismatch, st.p.BoundSHA, currentSHA)
	case approver == st.p.RequestedBy:
		return res, ErrSelfApproval
	}
	h := g.handlers[st.p.Action]
	if h.Approvers == nil || !h.Approvers(approver) {
		return res, ErrNotAllowed
	}
	if st.approved[approver] {
		return res, ErrDuplicateClick
	}
	st.approved[approver] = true
	res.Approvals = len(st.approved)
	if res.Approvals < st.p.Required {
		return res, nil
	}
	st.executed = true
	if h.Check != nil {
		if err := h.Check(st.p.Target); err != nil {
			st.runErr = fmt.Errorf("%w: %v", ErrInvalidArguments, err)
			return res, st.runErr
		}
	}
	st.runErr = h.Run(st.p.Target)
	res.Executed = st.runErr == nil
	return res, st.runErr
}

// Reject는 거절 버튼 콜백이다. 허용된 승인자만 거절할 수 있다.
func (g *Gate) Reject(id, approver string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	st, ok := g.props[id]
	if !ok {
		return ErrUnknownProposal
	}
	if st.executed {
		return ErrAlreadyExecuted
	}
	h := g.handlers[st.p.Action]
	if h.Approvers == nil || !h.Approvers(approver) {
		return ErrNotAllowed
	}
	st.rejected = true
	return nil
}
