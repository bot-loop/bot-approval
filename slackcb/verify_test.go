package slackcb

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Slack 문서의 서명 예시 벡터. 가짜 키다.
const (
	vecSecret = "8f742231b10e8888abcd99yyyzzz85a5"
	vecTS     = "1531420618"
	vecBody   = "token=xyzz0WbapA4vBCDEFasx0q6G&team_id=T1DC2JH3J&team_domain=testteamnow&channel_id=G8PSS9T3V&channel_name=foobar&user_id=U2CERLKJA&user_name=roadrunner&command=%2Fwebhook-collect&text=&response_url=https%3A%2F%2Fhooks.slack.com%2Fcommands%2FT1DC2JH3J%2F397700885554%2F96rGlfmibIGlgcZRskXaIFfN&trigger_id=398738663015.47445629121.803a0bc887a14d10d2c447fce8b6703c"
	vecSig    = "v0=a2114d57b48eac39b9ad189dd8316235a7b4a8d21a10bd27519666489c69b503"
)

func TestVerify(t *testing.T) {
	now := time.Unix(1531420618, 0)
	hdr := func(ts, sig string) http.Header {
		h := http.Header{}
		if ts != "" {
			h.Set("X-Slack-Request-Timestamp", ts)
		}
		if sig != "" {
			h.Set("X-Slack-Signature", sig)
		}
		return h
	}
	tests := []struct {
		name   string
		secret string
		h      http.Header
		body   string
		now    time.Time
		want   error
	}{
		{"공식 벡터", vecSecret, hdr(vecTS, vecSig), vecBody, now, nil},
		{"다른 키", vecSecret[:len(vecSecret)-1] + "6", hdr(vecTS, vecSig), vecBody, now, ErrBadSignature},
		{"본문 한 글자 바뀜", vecSecret, hdr(vecTS, vecSig), strings.Replace(vecBody, "text=&", "text=a&", 1), now, ErrBadSignature},
		{"서명 헤더 없음", vecSecret, hdr(vecTS, ""), vecBody, now, ErrBadSignature},
		{"v0= 없음", vecSecret, hdr(vecTS, strings.TrimPrefix(vecSig, "v0=")), vecBody, now, ErrBadSignature},
		{"대문자 16진", vecSecret, hdr(vecTS, "v0="+strings.ToUpper(strings.TrimPrefix(vecSig, "v0="))), vecBody, now, ErrBadSignature},
		{"시각 헤더 없음", vecSecret, hdr("", vecSig), vecBody, now, ErrBadSignature},
		{"시각 숫자 아님", vecSecret, hdr("abc", vecSig), vecBody, now, ErrBadSignature},
		{"5분 지남", vecSecret, hdr(vecTS, vecSig), vecBody, now.Add(301 * time.Second), ErrStaleTimestamp},
		{"정확히 5분", vecSecret, hdr(vecTS, vecSig), vecBody, now.Add(300 * time.Second), nil},
		{"미래 5분 넘음", vecSecret, hdr(vecTS, vecSig), vecBody, now.Add(-301 * time.Second), ErrStaleTimestamp},
		{"빈 키", "", hdr(vecTS, sign("", vecTS, vecBody)), vecBody, now, ErrBadSignature},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := Verify([]byte(tc.secret), tc.h, []byte(tc.body), tc.now, DefaultMaxSkew)
			if !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}
