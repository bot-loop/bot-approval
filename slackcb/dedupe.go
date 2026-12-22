package slackcb

import (
	"sync"
	"time"
)

const defaultDedupeTTL = 10 * time.Minute

// Deduper는 이미 받은 클릭을 가린다.
type Deduper interface {
	// Mark는 key를 처음 보면 참, ttl 안에 이미 봤으면 거짓을 돌려준다. 확인과 표시가 한 번에 일어난다.
	Mark(key string, now time.Time) bool
	// Forget은 표시를 지운다. 큐에 넣지 못했을 때 Slack 재시도가 다시 처리되게 한다.
	Forget(key string)
}

// MemDeduper는 메모리 구현이다. 재시작하면 표시가 사라지지만, 그때 같은 클릭이 다시 와도
// 게이트가 ErrDuplicateClick·ErrAlreadyExecuted로 막는다.
type MemDeduper struct {
	mu   sync.Mutex
	ttl  time.Duration
	seen map[string]time.Time
}

// NewMemDeduper는 ttl 동안 표시를 기억한다. ttl은 서명 시각 허용 폭(MaxSkew)보다 길어야
// 검증을 통과할 수 있는 재전송을 모두 잡는다. ttl이 0 이하면 10분.
func NewMemDeduper(ttl time.Duration) *MemDeduper {
	if ttl <= 0 {
		ttl = defaultDedupeTTL
	}
	return &MemDeduper{ttl: ttl, seen: map[string]time.Time{}}
}

func (d *MemDeduper) Mark(key string, now time.Time) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for k, at := range d.seen {
		if now.Sub(at) > d.ttl {
			delete(d.seen, k)
		}
	}
	if _, dup := d.seen[key]; dup {
		return false
	}
	d.seen[key] = now
	return true
}

func (d *MemDeduper) Forget(key string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.seen, key)
}
