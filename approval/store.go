package approval

import (
	"context"
	"time"
)

// Record는 저장소에 있는 제안 하나의 상태다.
type Record struct {
	Proposal   Proposal
	Approvers  []string // 승인한 순서
	Rejected   bool
	RejectedBy string
	Claimed    bool   // 실행을 선점함. 결과와 무관하게 다시 실행하지 않는 근거
	Finished   bool   // 실행 결과를 기록함
	RunErr     string // 실행 오류 문구. 성공이면 빈 값
}

// Store는 제안 상태를 보관한다. 승인 기록과 실행 선점은 AddApproval 한 번에 원자적으로 처리해,
// 프로세스가 여럿이거나 재시작돼도 1회 실행이 깨지지 않게 한다.
type Store interface {
	// Create는 새 제안을 넣는다. 같은 ID가 있으면 ErrDuplicateProposal.
	Create(ctx context.Context, p Proposal) error
	// Get은 사본을 돌려준다. 없으면 ErrUnknownProposal.
	Get(ctx context.Context, id string) (Record, error)
	// AddApproval은 원자적으로: 선점됐으면 ErrAlreadyExecuted, 거절됐으면 ErrRejected,
	// 같은 승인자가 있으면 ErrDuplicateClick. 아니면 승인자를 더하고 승인 수가 Required 이상이면
	// Claimed를 참으로 바꾸고 claimed=true를 돌려준다.
	AddApproval(ctx context.Context, id, approver string, at time.Time) (approvals int, claimed bool, err error)
	// Reject는 원자적으로: 선점됐으면 ErrAlreadyExecuted. 이미 거절됐으면 nil(첫 거절자 유지).
	Reject(ctx context.Context, id, approver string, at time.Time) error
	// Finish는 선점한 실행의 결과를 적는다. 선점 전이거나 이미 Finished면 오류.
	Finish(ctx context.Context, id string, runErr error, at time.Time) error
}
