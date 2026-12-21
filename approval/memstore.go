package approval

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"
)

// MemStore는 메모리에 제안을 두는 Store다. 프로세스가 끝나면 사라진다.
type MemStore struct {
	mu   sync.Mutex
	recs map[string]*Record
}

// NewMemStore는 빈 저장소를 만든다.
func NewMemStore() *MemStore {
	return &MemStore{recs: map[string]*Record{}}
}

func (m *MemStore) Create(_ context.Context, p Proposal) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.recs[p.ID]; ok {
		return ErrDuplicateProposal
	}
	m.recs[p.ID] = &Record{Proposal: p}
	return nil
}

func (m *MemStore) Get(_ context.Context, id string) (Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.recs[id]
	if !ok {
		return Record{}, ErrUnknownProposal
	}
	out := *r
	out.Approvers = slices.Clone(r.Approvers)
	return out, nil
}

func (m *MemStore) AddApproval(_ context.Context, id, approver string, _ time.Time) (int, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.recs[id]
	if !ok {
		return 0, false, ErrUnknownProposal
	}
	switch {
	case r.Claimed:
		return len(r.Approvers), false, ErrAlreadyExecuted
	case r.Rejected:
		return len(r.Approvers), false, ErrRejected
	case slices.Contains(r.Approvers, approver):
		return len(r.Approvers), false, ErrDuplicateClick
	}
	r.Approvers = append(r.Approvers, approver)
	if len(r.Approvers) >= r.Proposal.Required {
		r.Claimed = true
	}
	return len(r.Approvers), r.Claimed, nil
}

func (m *MemStore) Reject(_ context.Context, id, approver string, _ time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.recs[id]
	if !ok {
		return ErrUnknownProposal
	}
	if r.Claimed {
		return ErrAlreadyExecuted
	}
	if !r.Rejected {
		r.Rejected = true
		r.RejectedBy = approver
	}
	return nil
}

func (m *MemStore) Finish(_ context.Context, id string, runErr error, _ time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.recs[id]
	if !ok {
		return ErrUnknownProposal
	}
	if !r.Claimed {
		return errors.New("선점하지 않은 제안은 결과를 적을 수 없음")
	}
	if r.Finished {
		return errors.New("이미 결과를 적은 제안")
	}
	r.Finished = true
	if runErr != nil {
		r.RunErr = runErr.Error()
	}
	return nil
}
