package service

import (
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"time"

	"github.com/bot-loop/bot-approval/approval"
	"github.com/bot-loop/bot-approval/card"
	"github.com/bot-loop/bot-approval/reqauth"
	"github.com/bot-loop/bot-approval/signature"
	"github.com/bot-loop/bot-approval/slackcb"
)

const (
	maxProposalBytes    = 4 << 10
	maxInteractionBytes = 256 << 10
	clickTimeout        = 10 * time.Second
	readyTimeout        = 2 * time.Second
)

// proposalIDRE는 승인 문서보다 좁다. ID가 제안 API의 경로에 들어간다.
var proposalIDRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// 응답 코드. docs/gate-api.md의 표와 같다.
const (
	codeUnauthorized        = "unauthorized"
	codeWrongCaller         = "wrong_caller"
	codeTooLarge            = "too_large"
	codeBadRequest          = "bad_request"
	codeUnknownProposal     = "unknown_proposal"
	codeProposalConflict    = "proposal_conflict"
	codeProposalChanged     = "proposal_changed"
	codeInvalidProposal     = "invalid_proposal"
	codeUnknownAction       = "unknown_action"
	codeBoundSHAUnsupported = "bound_sha_unsupported"
	codeCardTooLarge        = "card_too_large"
	codeExpired             = "expired"
	codeProposalUnavailable = "proposal_unavailable"
	codeStoreUnavailable    = "store_unavailable"
	codeRoleUnavailable     = "role_unavailable"
	codeWrongApp            = "wrong_app"
	codeUnknownUser         = "unknown_user"
	codeSignFailed          = "sign_failed"
	codeDeliveryFailed      = "delivery_failed"

	outcomeRecorded = "recorded"
	outcomeSigned   = "signed"
	outcomeRejected = "rejected"
	outcomeRefused  = "refused"
	outcomeFailed   = "failed"
)

// Deps는 서비스를 조립하는 값이다.
type Deps struct {
	States     approval.StateStore
	Source     approval.ProposalSource
	Signer     *signature.Signer
	Files      Files
	Roles      approval.RoleChecker // nil이면 규칙 파일의 명단. 이슈 액션은 소유 팀도 본다
	Issues     IssueSource          // nil이면 close_issue를 승인할 수 없다
	Recorder   approval.Recorder    // nil이면 기록하지 않음
	AppID      string               // 승인 앱의 api_app_id
	CallerKeys map[string][]reqauth.Key
	Delivery   Delivery
	Log        *slog.Logger
	Now        func() time.Time // nil이면 time.Now
}

type server struct {
	Deps
	store  approval.Store
	gate   *approval.Gate
	worker *slackcb.Worker
}

// New는 게이트를 조립하고 HTTP 처리를 돌려준다.
func New(d Deps) (http.Handler, error) {
	if d.Signer == nil || d.Delivery == nil || d.Log == nil || d.AppID == "" || len(d.CallerKeys) == 0 {
		return nil, errors.New("service: Signer, Delivery, Log, AppID, CallerKeys가 모두 필요함")
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Roles == nil {
		d.Roles = fileRoles(d.Files.Rules)
	}
	store, err := approval.NewJoinedStore(d.States, d.Source)
	if err != nil {
		return nil, err
	}
	gate := approval.New(store, d.Now).WithIssuer(d.Signer)
	if d.Recorder != nil {
		gate.WithRecorder(d.Recorder)
	}
	roles := ownerRoles{next: d.Roles, owners: d.Files.Owners, issues: d.Issues, card: d.Signer.Card}
	for action, rule := range d.Files.Rules {
		// 발급기가 있어 Run은 불리지 않는다. 실행은 승인 문서를 검증하는 쪽이 한다.
		gate.Register(action, approval.Handler{Roles: roles, MinApprovals: rule.MinApprovals})
	}
	s := &server{Deps: d, store: store, gate: gate, worker: &slackcb.Worker{Gate: gate}}

	mux := http.NewServeMux()
	mux.Handle("POST /v1/proposals", s.route(CallerOntology, maxProposalBytes, s.propose))
	mux.Handle("POST /v1/interactions", s.route(CallerRuntime, maxInteractionBytes, s.interact))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		s.write(w, http.StatusOK, status{"ok"})
	})
	mux.HandleFunc("GET /readyz", s.ready)
	return mux, nil
}

type status struct {
	Status string `json:"status"`
}

type errorBody struct {
	Code string `json:"code"`
}

type proposalBody struct {
	ProposalID string       `json:"proposal_id"`
	CardSHA256 string       `json:"card_sha256"`
	Message    card.Message `json:"message"`
}

type outcomeBody struct {
	Outcome   string `json:"outcome"`
	Code      string `json:"code"`
	Approvals int    `json:"approvals"`
	Required  int    `json:"required"`
}

// entry는 요청 하나의 로그 필드다. 본문, reason, 인자, 비밀값은 담지 않는다.
type entry struct {
	proposalID, approver, outcome, code string
	approvals, required                 int
	err                                 error // 판단하지 못한 오류
}

type handlerFunc func(r *http.Request, body []byte, e *entry) (int, any)

func fail(e *entry, status int, code string, err error) (int, any) {
	e.code, e.err = code, err
	return status, errorBody{code}
}

// route는 본문 상한, 요청 서명, 호출자를 확인한 뒤 h를 부르고 로그를 남긴다.
func (s *server) route(want string, limit int64, h handlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		var (
			e      entry
			caller string
			code   int
			out    any
		)
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
		var tooBig *http.MaxBytesError
		switch {
		case errors.As(err, &tooBig):
			code, out = fail(&e, http.StatusRequestEntityTooLarge, codeTooLarge, nil)
		case err != nil:
			code, out = fail(&e, http.StatusBadRequest, codeBadRequest, err)
		default:
			caller, err = reqauth.Verify(s.CallerKeys, r, body, s.Now())
			switch {
			case err != nil:
				code, out = fail(&e, http.StatusUnauthorized, codeUnauthorized, nil)
			case caller != want:
				code, out = fail(&e, http.StatusForbidden, codeWrongCaller, nil)
			default:
				code, out = h(r, body, &e)
			}
		}
		s.write(w, code, out)
		attrs := []any{
			"path", r.URL.Path, "caller", caller, "proposal_id", e.proposalID, "approver", e.approver,
			"outcome", e.outcome, "code", e.code, "approvals", e.approvals, "required", e.required,
			"duration_ms", time.Since(start).Milliseconds(),
		}
		if e.err != nil {
			attrs = append(attrs, "err", e.err.Error())
		}
		s.Log.Info("request", attrs...)
	})
}

func (s *server) write(w http.ResponseWriter, code int, body any) {
	b, err := json.Marshal(body)
	if err != nil {
		s.Log.Error("응답 직렬화 실패", "err", err.Error())
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	if _, err := w.Write(b); err != nil {
		s.Log.Info("응답 쓰기 실패", "err", err.Error())
	}
}

func (s *server) ready(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), readyTimeout)
	defer cancel()
	// 원본 API는 보지 않는다. 원본이 멈추면 모든 복제본이 함께 빠진다.
	if _, err := s.States.Get(ctx, ""); !errors.Is(err, approval.ErrUnknownProposal) {
		s.Log.Error("저장소를 읽지 못함", "err", errString(err))
		s.write(w, http.StatusServiceUnavailable, errorBody{codeStoreUnavailable})
		return
	}
	s.write(w, http.StatusOK, status{"ok"})
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// storeError는 store.Get의 오류를 응답으로 바꾼다.
// ErrProposalUnavailable은 원인을 감싸므로 ErrUnknownProposal보다 먼저 본다.
func storeError(e *entry, err error) (int, any) {
	switch {
	case errors.Is(err, approval.ErrProposalUnavailable):
		return fail(e, http.StatusServiceUnavailable, codeProposalUnavailable, err)
	case errors.Is(err, approval.ErrProposalChanged):
		return fail(e, http.StatusConflict, codeProposalConflict, nil)
	}
	return fail(e, http.StatusServiceUnavailable, codeStoreUnavailable, err)
}

// propose는 POST /v1/proposals다. 요청에는 ID만 받고 내용은 원본에서 읽는다.
func (s *server) propose(r *http.Request, body []byte, e *entry) (int, any) {
	var req struct {
		ProposalID string `json:"proposal_id"`
	}
	if err := json.Unmarshal(body, &req, json.RejectUnknownMembers(true)); err != nil || !proposalIDRE.MatchString(req.ProposalID) {
		return fail(e, http.StatusBadRequest, codeBadRequest, nil)
	}
	id := req.ProposalID
	e.proposalID = id
	ctx := r.Context()

	p, err := s.Source.Proposal(ctx, id)
	if err != nil {
		return sourceError(e, err)
	}
	rec, err := s.store.Get(ctx, id)
	existing := err == nil
	if err != nil && !errors.Is(err, approval.ErrUnknownProposal) {
		return storeError(e, err)
	}
	if p.BoundSHA != "" {
		// 클릭 시점의 커밋을 다시 읽는 코드가 없어 받아도 승인될 수 없다.
		return fail(e, http.StatusUnprocessableEntity, codeBoundSHAUnsupported, nil)
	}
	c, err := s.Signer.Card(p)
	switch {
	case errors.Is(err, signature.ErrActionDef):
		return fail(e, http.StatusUnprocessableEntity, codeUnknownAction, err)
	case errors.Is(err, signature.ErrCard):
		return fail(e, http.StatusUnprocessableEntity, codeInvalidProposal, err)
	case err != nil:
		return sourceError(e, err)
	}
	sum, err := c.SHA256()
	if err != nil {
		return fail(e, http.StatusUnprocessableEntity, codeInvalidProposal, err)
	}
	p.CardSHA256, p.Required = sum, s.Files.Rules[p.Action].MinApprovals
	if existing {
		// 접수 때 확정한 조건으로 같은 카드를 다시 만든다.
		p.Required, p.ExpiresAt = rec.Proposal.Required, rec.Proposal.ExpiresAt
	}
	msg, err := card.New(c, card.View{ProposalID: id, RequestedBy: p.RequestedBy, Required: p.Required, ExpiresAt: p.ExpiresAt})
	switch {
	case errors.Is(err, card.ErrTooLarge):
		return fail(e, http.StatusUnprocessableEntity, codeCardTooLarge, err)
	case err != nil:
		return fail(e, http.StatusUnprocessableEntity, codeInvalidProposal, err)
	}
	e.required = p.Required
	created := proposalBody{ProposalID: id, CardSHA256: sum, Message: msg}

	if !existing {
		err := s.gate.Propose(ctx, p)
		switch {
		case err == nil:
			e.outcome = "proposed"
			return http.StatusCreated, created
		case errors.Is(err, approval.ErrDuplicateProposal): // 같은 접수가 겹침
			if rec, err = s.store.Get(ctx, id); err != nil {
				return storeError(e, err)
			}
		case errors.Is(err, approval.ErrExpired):
			return fail(e, http.StatusUnprocessableEntity, codeExpired, nil)
		case errors.Is(err, approval.ErrInvalidProposal):
			return fail(e, http.StatusUnprocessableEntity, codeInvalidProposal, err)
		default:
			return fail(e, http.StatusServiceUnavailable, codeStoreUnavailable, err)
		}
	}
	e.approvals = len(rec.Approvers)
	if rec.Claimed || rec.Rejected || !s.Now().Before(rec.Proposal.ExpiresAt) || rec.Proposal.CardSHA256 != sum {
		return fail(e, http.StatusConflict, codeProposalConflict, nil)
	}
	e.outcome = "repeated"
	return http.StatusOK, created
}

// sourceError는 접수 중에 원본을 읽다 난 오류다.
func sourceError(e *entry, err error) (int, any) {
	switch {
	case errors.Is(err, approval.ErrUnknownProposal):
		return fail(e, http.StatusNotFound, codeUnknownProposal, nil)
	case errors.Is(err, approval.ErrInvalidProposal):
		return fail(e, http.StatusUnprocessableEntity, codeInvalidProposal, err)
	}
	return fail(e, http.StatusServiceUnavailable, codeProposalUnavailable, err)
}

// interact는 POST /v1/interactions다. 결과를 응답에 담아야 해 요청 안에서 끝까지 처리한다.
func (s *server) interact(r *http.Request, body []byte, e *entry) (int, any) {
	click, err := slackcb.ParseInteraction(body)
	if err != nil {
		return fail(e, http.StatusBadRequest, codeBadRequest, nil)
	}
	e.proposalID = click.ProposalID
	if click.AppID != s.AppID {
		return fail(e, http.StatusForbidden, codeWrongApp, nil)
	}
	approver, ok := s.Files.Users[click.TeamID+"/"+click.UserID]
	if !ok {
		return fail(e, http.StatusForbidden, codeUnknownUser, nil)
	}
	e.approver = approver

	// 부른 쪽이 먼저 끊어도 선점한 제안의 서명과 전달을 마친다.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), clickTimeout)
	defer cancel()
	res, err := s.worker.Handle(ctx, slackcb.Job{Click: click, Approver: approver, ReceivedAt: s.Now()})
	e.approvals, e.required = res.Approvals, res.Required

	done := func(outcome, code string, cause error) (int, any) {
		e.outcome, e.code, e.err = outcome, code, cause
		return http.StatusOK, outcomeBody{Outcome: outcome, Code: code, Approvals: res.Approvals, Required: res.Required}
	}
	if res.Envelope != "" {
		// 결과 기록이 실패해도 서명은 끝났고 다시 발급하지 않으므로 전달한다.
		if derr := s.Delivery.Deliver(ctx, click.ProposalID, []byte(res.Envelope)); derr != nil {
			return done(outcomeFailed, codeDeliveryFailed, errors.Join(err, derr))
		}
		return done(outcomeSigned, "", err)
	}
	switch {
	case err == nil && click.Decision == slackcb.Reject:
		return done(outcomeRejected, "", nil)
	case err == nil:
		return done(outcomeRecorded, "", nil)
	case errors.Is(err, approval.ErrSignFailed):
		return done(outcomeFailed, codeSignFailed, err)
	case errors.Is(err, approval.ErrProposalUnavailable):
		return fail(e, http.StatusServiceUnavailable, codeProposalUnavailable, err)
	case errors.Is(err, approval.ErrProposalChanged):
		return fail(e, http.StatusConflict, codeProposalChanged, nil)
	case errors.Is(err, approval.ErrUnknownProposal):
		return fail(e, http.StatusNotFound, codeUnknownProposal, nil)
	case errors.Is(err, approval.ErrRoleUnavailable):
		return fail(e, http.StatusServiceUnavailable, codeRoleUnavailable, err)
	case approval.RefusalCode(err) != "other" || errors.Is(err, approval.ErrUnknownAction):
		return done(outcomeRefused, approval.RefusalCode(err), nil)
	}
	return fail(e, http.StatusServiceUnavailable, codeStoreUnavailable, err)
}
