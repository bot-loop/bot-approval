package storetest

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/bot-loop/bot-approval/approval"
)

// Contents는 메모리 제안 원본이다.
type Contents struct {
	mu    sync.Mutex
	props map[string]approval.Proposal
}

var _ approval.ProposalSource = (*Contents)(nil)

// NewContents는 빈 원본을 만든다.
func NewContents() *Contents {
	return &Contents{props: map[string]approval.Proposal{}}
}

// Put은 제안을 넣는다. 같은 ID면 덮어쓴다.
func (c *Contents) Put(p approval.Proposal) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.props[p.ID] = p
}

func (c *Contents) Proposal(_ context.Context, id string) (approval.Proposal, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p, ok := c.props[id]
	if !ok {
		return approval.Proposal{}, fmt.Errorf("%w: %s", approval.ErrUnknownProposal, id)
	}
	return p, nil
}

func (c *Contents) add(p approval.Proposal) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.props[p.ID]; !ok {
		c.props[p.ID] = p
	}
}

type joined struct {
	*approval.JoinedStore
	contents *Contents
}

func (j joined) Create(ctx context.Context, p approval.Proposal) error {
	j.contents.add(p)
	return j.JoinedStore.Create(ctx, p)
}

// Join은 s와 c를 묶은 Store를 만든다. Create는 c에 없는 제안을 넣고 이어서 저장한다.
func Join(t *testing.T, s approval.StateStore, c *Contents) approval.Store {
	t.Helper()
	j, err := approval.NewJoinedStore(s, c)
	if err != nil {
		t.Fatal(err)
	}
	return joined{JoinedStore: j, contents: c}
}

// Marked는 여섯 내용 필드에 서로 다른 표시 문자열을 넣은 제안과 그 표시들을 돌려준다.
// 저장소가 제안 내용을 남기지 않는지 시험할 때 쓴다.
func Marked(expires time.Time) (approval.Proposal, []string) {
	p := approval.Proposal{
		ID: "p1", Action: "mark-action", Target: "mark-target", Reason: "mark-reason",
		RequestedBy: "mark-requester", BoundSHA: "mark-sha", TraceParent: "mark-trace",
		ExpiresAt: expires, Required: 1,
	}
	return p, []string{p.Action, p.Target, p.Reason, p.RequestedBy, p.BoundSHA, p.TraceParent}
}
