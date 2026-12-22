// Package slackcb은 Slack 버튼 콜백을 받는 입구다. 콜백은 신뢰하지 않는 입력이라
// 서명과 시각을 확인하고, 같은 클릭은 한 번만 큐에 넣는다. 변경 실행 권한은 여기에 없고
// 큐에서 꺼낸 작업자가 approval.Gate를 부른다.
package slackcb

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
)

var (
	ErrBadSignature   = errors.New("서명 검증 실패")
	ErrStaleTimestamp = errors.New("요청 시각이 허용 범위 밖")
	ErrBadPayload     = errors.New("콜백 본문 형식 오류")
)

// DefaultMaxSkew는 Slack 문서가 정한 허용 시각 차이다.
const DefaultMaxSkew = 5 * time.Minute

const (
	headerSignature = "X-Slack-Signature"
	headerTimestamp = "X-Slack-Request-Timestamp"
)

// Verify는 Slack 서명을 검사한다. body는 읽은 그대로의 원본이다.
func Verify(secret []byte, h http.Header, body []byte, now time.Time, maxSkew time.Duration) error {
	if len(secret) == 0 {
		return ErrBadSignature
	}
	tsHeader := h.Get(headerTimestamp)
	ts, err := strconv.ParseInt(tsHeader, 10, 64)
	if err != nil || ts < 0 {
		return ErrBadSignature
	}
	if skew := now.Unix() - ts; skew > int64(maxSkew.Seconds()) || -skew > int64(maxSkew.Seconds()) {
		return ErrStaleTimestamp
	}
	got := h.Get(headerSignature)
	if !strings.HasPrefix(got, "v0=") {
		return ErrBadSignature
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("v0:" + tsHeader + ":"))
	mac.Write(body)
	want := "v0=" + hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(got), []byte(want)) {
		return ErrBadSignature
	}
	return nil
}
