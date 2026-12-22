package slackcb

import (
	"context"
	"fmt"

	"github.com/bot-loop/bot-approval/approval"
)

// Worker는 큐에서 꺼낸 클릭을 게이트에 넘긴다.
type Worker struct {
	Gate *approval.Gate
	// CurrentSHA는 실행 직전에 제안 대상의 지금 커밋을 다시 읽는다. nil이면 빈 문자열을 넘긴다
	// (BoundSHA가 있는 제안은 게이트가 SHA 불일치로 거부한다).
	CurrentSHA func(ctx context.Context, proposalID string) (string, error)
	// Report는 처리 결과를 알리는 자리다. nil이면 부르지 않는다.
	Report func(ctx context.Context, j Job, res approval.Result, err error)
}

// Handle은 작업 하나를 처리한다.
func (w *Worker) Handle(ctx context.Context, j Job) (approval.Result, error) {
	var (
		res approval.Result
		err error
	)
	switch j.Click.Decision {
	case Approve:
		res, err = w.approve(ctx, j)
	case Reject:
		err = w.Gate.Reject(ctx, j.Click.ProposalID, j.Approver)
	default:
		err = fmt.Errorf("%w: 모르는 결정 %d", ErrBadPayload, j.Click.Decision)
	}
	if w.Report != nil {
		w.Report(ctx, j, res, err)
	}
	return res, err
}

func (w *Worker) approve(ctx context.Context, j Job) (approval.Result, error) {
	var sha string
	if w.CurrentSHA != nil {
		var err error
		if sha, err = w.CurrentSHA(ctx, j.Click.ProposalID); err != nil {
			return approval.Result{}, fmt.Errorf("커밋 다시 읽기 실패: %w", err)
		}
	}
	return w.Gate.ApproveCard(ctx, j.Click.ProposalID, j.Approver, sha, j.Click.CardSHA256)
}

// Loop는 ctx가 끝나거나 jobs가 닫힐 때까지 작업을 처리한다.
func (w *Worker) Loop(ctx context.Context, jobs <-chan Job) {
	for {
		select {
		case <-ctx.Done():
			return
		case j, ok := <-jobs:
			if !ok {
				return
			}
			w.Handle(ctx, j) //nolint:errcheck // 결과는 Report로 알린다
		}
	}
}
