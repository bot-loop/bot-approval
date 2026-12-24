package proposalapi

import (
	"context"
	"errors"
	"net/url"
	"regexp"

	"github.com/bot-loop/bot-approval/approval"
	"github.com/bot-loop/bot-approval/internal/service"
)

// issueIDRE는 온톨로지 Issue 객체의 ID다. 뒤는 GitHub node_id나 Jira 이슈의 숫자 ID다. 요청 경로에 들어간다.
var issueIDRE = regexp.MustCompile(`^issue:[A-Za-z0-9_=-]+$`)

var (
	errInvalidIssue = errors.New("이슈 응답을 쓸 수 없음")
	errStaleIssue   = errors.New("온톨로지의 이슈가 신선도 목표를 넘김")
)

var _ service.IssueSource = (*Client)(nil)

// issueResponse는 200 응답이다. 포인터라 빠진 필드와 null을 가려낸다. 모르는 필드는 무시한다.
type issueResponse struct {
	ID      *string `json:"id"`
	Tracker *string `json:"tracker"`
	Key     *string `json:"key"`
	Repo    *string `json:"repo"`
	Stale   *bool   `json:"stale"`
}

// Issue는 service.IssueSource 구현이다. 없는 이슈만 approval.ErrOwnerUnknown이고 그 밖은 판단하지 못한 오류다.
func (c *Client) Issue(ctx context.Context, id string) (service.Issue, error) {
	if !issueIDRE.MatchString(id) {
		return service.Issue{}, approval.ErrOwnerUnknown
	}
	var r issueResponse
	if err := c.get(ctx, "/v1/issues/"+id, approval.ErrOwnerUnknown, errInvalidIssue, &r); err != nil {
		// url.Error의 주소에는 액션 인자인 이슈 ID가 있고, 이 오류는 로그에 남는다.
		if ue, ok := errors.AsType[*url.Error](err); ok {
			err = ue.Err
		}
		return service.Issue{}, err
	}
	if r.ID == nil || r.Tracker == nil || r.Key == nil || r.Repo == nil || r.Stale == nil || *r.ID != id {
		return service.Issue{}, errInvalidIssue
	}
	// 다른 저장소나 프로젝트로 옮긴 이슈를 옛 소유 팀이 승인할 수 있다.
	if *r.Stale {
		return service.Issue{}, errStaleIssue
	}
	return service.Issue{Tracker: *r.Tracker, Key: *r.Key, Repo: *r.Repo}, nil
}
