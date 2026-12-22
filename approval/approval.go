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
	"context"
	"errors"
	"fmt"
	"regexp"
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
	ErrSignFailed       = errors.New("승인 문서 서명 실패")

	ErrDuplicateProposal = errors.New("같은 ID의 제안이 이미 있음")
	ErrInvalidProposal   = errors.New("제안 형식 오류")
	ErrCardMismatch      = errors.New("승인한 카드와 제안의 카드가 다름")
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
	// TraceParent는 제안을 만든 봇 실행의 W3C traceparent다. 기록기가 승인 경과를 같은 trace에 붙일 때 쓴다.
	TraceParent string
	// CardSHA256은 승인자에게 보여 준 카드의 해시(소문자 16진 64자)다. 게이트는 내용을 모르고 비교만 한다.
	CardSHA256 string
}

// Handler는 등록된 행동 하나다. Check는 실행 직전 인자 검사, Run은 실제 변경이다.
type Handler struct {
	Approvers func(approver string) bool
	Roles     RoleChecker // 있으면 Approvers를 보지 않는다
	Check     func(ctx context.Context, target string) error
	Run       func(ctx context.Context, target string) error
	// MinApprovals는 이 행동에 필요한 최소 승인자 수다. 제안의 Required가 더 작으면 이 값으로 올린다.
	MinApprovals int
}

var cardHashRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Gate는 핸들러를 들고, 제안 상태는 Store에 맡긴다.
type Gate struct {
	mu       sync.RWMutex
	handlers map[string]Handler
	store    Store
	now      func() time.Time
	recorder Recorder
	issuer   Issuer
}

// New는 게이트를 만든다. store가 nil이면 NewMemStore, now가 nil이면 time.Now를 쓴다.
func New(store Store, now func() time.Time) *Gate {
	if store == nil {
		store = NewMemStore()
	}
	if now == nil {
		now = time.Now
	}
	return &Gate{handlers: map[string]Handler{}, store: store, now: now}
}

// Register는 버튼 이름에 핸들러를 붙인다.
func (g *Gate) Register(action string, h Handler) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.handlers[action] = h
}

func (g *Gate) handler(action string) (Handler, bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	h, ok := g.handlers[action]
	return h, ok
}

// Propose는 봇의 제안을 받아 둔다. 등록되지 않은 행동, 빈 ID·요청자·대상, 이미 만료된 제안,
// 같은 ID의 제안은 받지 않는다.
func (g *Gate) Propose(ctx context.Context, p Proposal) error {
	h, ok := g.handler(p.Action)
	if !ok {
		return fmt.Errorf("%w: %s", ErrUnknownAction, p.Action)
	}
	for _, f := range []struct{ name, value string }{
		{"ID", p.ID}, {"RequestedBy", p.RequestedBy}, {"Target", p.Target},
	} {
		if f.value == "" {
			return fmt.Errorf("%w: %s 없음", ErrInvalidProposal, f.name)
		}
	}
	if !g.now().Before(p.ExpiresAt) {
		return ErrExpired
	}
	if p.TraceParent == "" && g.getRecorder() != nil {
		return fmt.Errorf("%w: TraceParent 없음", ErrInvalidProposal)
	}
	if g.getIssuer() != nil && !cardHashRE.MatchString(p.CardSHA256) {
		return fmt.Errorf("%w: CardSHA256 없음", ErrInvalidProposal)
	}
	p.Required = max(p.Required, h.MinApprovals, 1)
	if err := g.store.Create(ctx, p); err != nil {
		return err
	}
	now := g.now()
	g.emit(ctx, Event{Kind: EventProposed, Proposal: p, Actor: p.RequestedBy, Start: now, End: now})
	return nil
}

// Result는 승인 클릭 한 번의 결과다.
type Result struct {
	Executed bool // 이번 클릭으로 실행됐나
	// Envelope는 이번 클릭으로 승인 수가 차서 발급한 서명된 승인 문서다. Issuer를 단 게이트에서만 채워진다.
	Envelope  string
	Approvals int // 지금까지 모인 승인 수
	Required  int
}

// Approve는 카드가 없는 제안의 승인이다. 카드가 있는 제안이면 ErrCardMismatch다.
func (g *Gate) Approve(ctx context.Context, id, approver, currentSHA string) (Result, error) {
	return g.ApproveCard(ctx, id, approver, currentSHA, "")
}

// ApproveCard는 카드의 승인 버튼 콜백이다. currentSHA는 콜백 시점에 다시 읽은 대상 커밋,
// cardSHA256은 누른 카드의 해시다.
// 승인 수가 채워지면 그 자리에서 한 번 실행한다.
//
// 만료·SHA·카드 해시·요청자는 제안이 만들어진 뒤 바뀌지 않아 저장소 밖에서 본다.
// 선점·거절·중복 클릭은 바뀌는 값이라 AddApproval에서 저장소가 다시 본다.
func (g *Gate) ApproveCard(ctx context.Context, id, approver, currentSHA, cardSHA256 string) (Result, error) {
	rec, err := g.store.Get(ctx, id)
	if err != nil {
		return Result{}, err
	}
	p := rec.Proposal
	res := Result{Approvals: len(rec.Approvers), Required: p.Required}
	refuse := func(err error) (Result, error) {
		g.refuse(ctx, p, approver, res.Approvals, err)
		return res, err
	}
	switch {
	case rec.Claimed:
		return refuse(ErrAlreadyExecuted)
	case rec.Rejected:
		return refuse(ErrRejected)
	case !g.now().Before(p.ExpiresAt):
		return refuse(ErrExpired)
	case p.BoundSHA != "" && p.BoundSHA != currentSHA:
		return refuse(fmt.Errorf("%w: 승인 대상 %s, 지금 %s", ErrSHAMismatch, p.BoundSHA, currentSHA))
	case p.CardSHA256 != cardSHA256:
		return refuse(ErrCardMismatch)
	case approver == p.RequestedBy:
		return refuse(ErrSelfApproval)
	}
	h, ok := g.handler(p.Action)
	if !ok {
		return refuse(fmt.Errorf("%w: %s", ErrUnknownAction, p.Action))
	}
	if err := h.authorize(ctx, p, approver); err != nil {
		return refuse(err)
	}
	approvals, claimed, err := g.store.AddApproval(ctx, id, approver, g.now())
	if err != nil {
		if refusal(err) {
			return refuse(err)
		}
		return res, err
	}
	res.Approvals = approvals
	at := g.now()
	g.emit(ctx, Event{Kind: EventApproval, Proposal: p, Actor: approver, Approvals: approvals, Start: at, End: at})
	if !claimed {
		return res, nil
	}
	start := g.now()
	if err := h.precheck(ctx, p.Target); err != nil {
		return g.finish(ctx, res, p, approver, approvals, start, err)
	}
	if issuer := g.getIssuer(); issuer != nil {
		return g.issue(ctx, issuer, res, p, approver, approvals, start)
	}
	return g.finish(ctx, res, p, approver, approvals, start, h.Run(ctx, p.Target))
}

// precheck는 실행 직전 인자 검사다. Check가 없으면 통과한다.
func (h Handler) precheck(ctx context.Context, target string) error {
	if h.Check == nil {
		return nil
	}
	if err := h.Check(ctx, target); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidArguments, err)
	}
	return nil
}

// finish는 선점한 실행의 결과를 기록기와 저장소에 남긴다.
func (g *Gate) finish(ctx context.Context, res Result, p Proposal, approver string, approvals int, start time.Time, runErr error) (Result, error) {
	end := g.now()
	res.Executed = runErr == nil
	e := Event{Kind: EventExecuted, Proposal: p, Actor: approver, Approvals: approvals, Start: start, End: end}
	if runErr != nil {
		e.Kind, e.Err = EventFailed, runErr
	}
	g.emit(ctx, e)
	if finErr := g.store.Finish(ctx, p.ID, runErr, end); finErr != nil {
		return res, errors.Join(runErr, fmt.Errorf("실행 결과 기록 실패: %w", finErr))
	}
	return res, runErr
}

// issue는 승인 수가 찬 제안에 서명한 승인 문서를 발급한다. 실행은 문서를 검증하는 쪽이 한다.
// 선점은 이미 끝났으므로 같은 제안에 두 번 서명하지 않는다. 문서를 잃어도 다시 발급하지 않고 새 제안을 만든다.
func (g *Gate) issue(ctx context.Context, issuer Issuer, res Result, p Proposal, approver string, approvals int, start time.Time) (Result, error) {
	rec, err := g.store.Get(ctx, p.ID)
	var envelope []byte
	if err == nil {
		envelope, err = issuer.Issue(rec, g.now())
	}
	if err != nil {
		return g.finish(ctx, res, p, approver, approvals, start, fmt.Errorf("%w: %v", ErrSignFailed, err))
	}
	end := g.now()
	res.Envelope = string(envelope)
	g.emit(ctx, Event{Kind: EventSigned, Proposal: p, Actor: approver, Approvals: approvals, Start: start, End: end})
	if finErr := g.store.Finish(ctx, p.ID, nil, end); finErr != nil {
		return res, fmt.Errorf("발급 결과 기록 실패: %w", finErr)
	}
	return res, nil
}

// refuse는 게이트 검사로 거부한 클릭을 기록기에 알린다.
func (g *Gate) refuse(ctx context.Context, p Proposal, actor string, approvals int, err error) {
	at := g.now()
	g.emit(ctx, Event{Kind: EventRefused, Proposal: p, Actor: actor, Approvals: approvals, Start: at, End: at, Err: err})
}

// Reject는 거절 버튼 콜백이다. 허용된 승인자만 거절할 수 있다.
func (g *Gate) Reject(ctx context.Context, id, approver string) error {
	rec, err := g.store.Get(ctx, id)
	if err != nil {
		return err
	}
	p := rec.Proposal
	approvals := len(rec.Approvers)
	if rec.Claimed {
		g.refuse(ctx, p, approver, approvals, ErrAlreadyExecuted)
		return ErrAlreadyExecuted
	}
	h, ok := g.handler(p.Action)
	if !ok {
		err := fmt.Errorf("%w: %s", ErrUnknownAction, p.Action)
		g.refuse(ctx, p, approver, approvals, err)
		return err
	}
	if err := h.authorize(ctx, p, approver); err != nil {
		g.refuse(ctx, p, approver, approvals, err)
		return err
	}
	at := g.now()
	if err := g.store.Reject(ctx, id, approver, at); err != nil {
		if refusal(err) {
			g.refuse(ctx, p, approver, approvals, err)
		}
		return err
	}
	g.emit(ctx, Event{Kind: EventRejected, Proposal: p, Actor: approver, Approvals: approvals, Start: at, End: at})
	return nil
}
