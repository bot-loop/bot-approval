package slackcb

import (
	"errors"
	"io"
	"net/http"
	"time"
)

const maxBodyBytes = 64 << 10

// Job은 큐에 넣는 작업이다. 핸들러는 게이트를 부르지 않는다.
type Job struct {
	Click      Click
	Approver   string // Users가 돌려준 게이트용 사람 ID
	ReceivedAt time.Time
}

// Config는 핸들러 설정이다.
type Config struct {
	Secret  []byte
	Now     func() time.Time // nil이면 time.Now
	MaxSkew time.Duration    // 0이면 DefaultMaxSkew
	// Users는 Slack 팀·사용자를 게이트가 쓰는 사람 ID로 바꾼다.
	// 제안의 RequestedBy와 같은 이름 공간이어야 자기 승인 금지가 동작한다. 모르는 사용자면 ok=false.
	Users  func(teamID, userID string) (approver string, ok bool)
	Dedupe Deduper
	Jobs   chan<- Job
}

type handler struct {
	Config
}

// NewHandler는 Slack 버튼 콜백 핸들러를 만든다.
func NewHandler(c Config) (http.Handler, error) {
	switch {
	case len(c.Secret) == 0:
		return nil, errors.New("slackcb: Secret이 비어 있음")
	case c.Users == nil:
		return nil, errors.New("slackcb: Users가 nil")
	case c.Dedupe == nil:
		return nil, errors.New("slackcb: Dedupe가 nil")
	case c.Jobs == nil:
		return nil, errors.New("slackcb: Jobs가 nil")
	case c.MaxSkew < 0:
		return nil, errors.New("slackcb: MaxSkew가 음수")
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.MaxSkew == 0 {
		c.MaxSkew = DefaultMaxSkew
	}
	return &handler{c}, nil
}

// ServeHTTP는 3초 안에 끝나는 일만 한다. 실패 응답에는 상태 코드만 쓴다.
func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
		} else {
			w.WriteHeader(http.StatusBadRequest)
		}
		return
	}
	now := h.Now()
	if err := Verify(h.Secret, r.Header, body, now, h.MaxSkew); err != nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	click, err := ParseBlockAction(body)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	approver, ok := h.Users(click.TeamID, click.UserID)
	if !ok {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if !h.Dedupe.Mark(click.DedupeKey, now) {
		w.WriteHeader(http.StatusOK)
		return
	}
	select {
	case h.Jobs <- Job{Click: click, Approver: approver, ReceivedAt: now}:
		w.WriteHeader(http.StatusOK)
	default:
		h.Dedupe.Forget(click.DedupeKey)
		w.WriteHeader(http.StatusServiceUnavailable)
	}
}
