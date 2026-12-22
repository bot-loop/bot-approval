// Package botrecord는 승인 게이트의 사건을 bot-record 공통 기록으로 바꿔 OTel로 보낸다.
// 모든 사건은 제안을 만든 봇 실행의 trace(Proposal.TraceParent) 아래에 붙는다.
package botrecord

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"go.opentelemetry.io/otel/trace"

	"github.com/bot-loop/bot-approval/approval"
	"github.com/bot-loop/bot-record/otelrecord"
	"github.com/bot-loop/bot-record/record"
)

const (
	botID = "bot-approval"

	// 스키마 밖 bot. 키. 사건 종류와 그 시점의 승인 수.
	attrEvent     = "bot.event"
	attrApprovals = "bot.approvals"
	attrRefusal   = "bot.refusal"
)

// Config는 기록기 설정이다.
type Config struct {
	Tracer            trace.Tracer
	Version           string   // bot.version
	ExternalProviders []string // otelrecord.Options에 넘김
	// Errors는 기록 실패를 받는다. 기록 실패는 승인·실행 결과를 바꾸지 않으므로 여기로만 알린다.
	Errors func(error)
}

// Recorder는 approval.Recorder 구현이다.
type Recorder struct {
	tracer  trace.Tracer
	version string
	opts    otelrecord.Options
	errs    func(error)
}

var _ approval.Recorder = (*Recorder)(nil)

// New는 설정을 검사하고 기록기를 만든다.
func New(c Config) (*Recorder, error) {
	switch {
	case c.Tracer == nil:
		return nil, errors.New("tracer 없음")
	case c.Version == "":
		return nil, errors.New("version 없음")
	case c.Errors == nil:
		return nil, errors.New("errors 콜백 없음: 기록 실패를 삼키지 않으려면 받을 곳이 필요함")
	}
	return &Recorder{
		tracer: c.Tracer, version: c.Version, errs: c.Errors,
		opts: otelrecord.Options{ExternalProviders: c.ExternalProviders},
	}, nil
}

// Record는 사건 하나를 제안의 trace 아래 span으로 남긴다. 실패는 Errors로 보낸다.
func (r *Recorder) Record(ctx context.Context, e approval.Event) {
	ctx, err := otelrecord.ContextWithTraceParent(ctx, e.Proposal.TraceParent)
	if err != nil {
		r.errs(fmt.Errorf("제안 %s: %w", e.Proposal.ID, err))
		return
	}
	if _, err := otelrecord.Emit(ctx, r.tracer, toRun(e, r.version), r.opts); err != nil {
		r.errs(fmt.Errorf("제안 %s 사건 %s: %w", e.Proposal.ID, e.Kind, err))
	}
}

// refusalCodes는 거부 오류를 기록에 남길 코드로 바꾼다. 오류 문구에는 SHA 같은 값이 섞이므로 코드만 남긴다.
var refusalCodes = []struct {
	err  error
	code string
}{
	{approval.ErrSelfApproval, "self_approval"},
	{approval.ErrNotAllowed, "not_allowed"},
	{approval.ErrSHAMismatch, "sha_mismatch"},
	{approval.ErrDuplicateClick, "duplicate_click"},
	{approval.ErrAlreadyExecuted, "already_executed"},
	{approval.ErrRejected, "rejected"},
	{approval.ErrCardMismatch, "card_mismatch"},
}

func refusalCode(err error) string {
	for _, rc := range refusalCodes {
		if errors.Is(err, rc.err) {
			return rc.code
		}
	}
	return "other"
}

// toRun은 사건을 record.Run으로 바꾼다.
func toRun(e approval.Event, version string) record.Run {
	p := e.Proposal
	// 세 문자열 구조체라 Marshal은 실패하지 않는다.
	action, _ := json.Marshal(record.ProposedAction{Action: p.Action, Target: p.Target, Reason: p.Reason})
	attrs := record.Span{
		record.BotID:             botID,
		record.BotVersion:        version,
		record.TaskKey:           p.ID,
		record.DataScope:         "internal",
		record.OnBehalfOf:        p.RequestedBy,
		record.ProposedActionKey: string(action),
		record.ApprovalExpiresAt: p.ExpiresAt.UTC().Format(time.RFC3339),
		attrEvent:                string(e.Kind),
		attrApprovals:            int64(e.Approvals),
		record.Trigger:           "human",
		record.ExecutionStatus:   "success",
		record.ApprovalStatus:    "pending",
	}
	if p.BoundSHA != "" {
		attrs[record.ApprovalBoundSHA] = p.BoundSHA
	}
	switch e.Kind {
	case approval.EventProposed:
		attrs[record.Trigger] = "bot"
	case approval.EventApproval:
		attrs[record.ApprovedBy] = e.Actor
	case approval.EventExecuted, approval.EventSigned:
		attrs[record.ApprovalStatus] = "approved"
		attrs[record.ApprovedBy] = e.Actor
	case approval.EventFailed:
		attrs[record.ExecutionStatus] = "failure"
		attrs[record.ApprovalStatus] = "approved"
		attrs[record.ApprovedBy] = e.Actor
		attrs[record.Category] = "run_failed"
		switch {
		case errors.Is(e.Err, approval.ErrInvalidArguments):
			attrs[record.Category] = "invalid_arguments"
		case errors.Is(e.Err, approval.ErrSignFailed):
			attrs[record.Category] = "sign_failed"
		}
	case approval.EventRejected:
		attrs[record.ApprovalStatus] = "rejected"
	case approval.EventRefused:
		attrs[record.Category] = "refused"
		if errors.Is(e.Err, approval.ErrExpired) {
			attrs[record.ApprovalStatus] = "expired"
		} else {
			attrs[attrRefusal] = refusalCode(e.Err)
		}
	}
	return record.Run{Attrs: attrs, Start: e.Start, End: e.End}
}
