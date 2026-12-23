package approval

import (
	"context"
	"errors"
	"fmt"
)

// RoleChecker는 클릭 시점에 approver가 이 제안을 승인하거나 거절할 수 있는지 판단한다.
// 권한이 없으면 ErrNotAllowed(이를 감싼 ErrOwnerUnknown 포함), 판단하지 못하면 그 밖의 오류다.
type RoleChecker interface {
	CheckApprover(ctx context.Context, p Proposal, approver string) error
}

// ErrRoleUnavailable은 RoleChecker가 판단하지 못해 거부했다는 오류다.
var ErrRoleUnavailable = errors.New("승인 역할을 확인하지 못함")

// ErrOwnerUnknown은 대상의 소유 팀이 정해지지 않아 아무도 승인할 수 없다는 거부다.
var ErrOwnerUnknown = fmt.Errorf("%w: 대상의 소유 팀을 찾지 못함", ErrNotAllowed)

// authorize는 승인과 거절이 함께 쓰는 권한 판단이다. Roles도 Approvers도 없으면 거부한다.
func (h Handler) authorize(ctx context.Context, p Proposal, approver string) error {
	if h.Roles == nil {
		if h.Approvers == nil || !h.Approvers(approver) {
			return ErrNotAllowed
		}
		return nil
	}
	err := h.Roles.CheckApprover(ctx, p, approver)
	if err == nil || errors.Is(err, ErrNotAllowed) {
		return err
	}
	return fmt.Errorf("%w: %w", ErrRoleUnavailable, err)
}
