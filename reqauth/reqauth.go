// Package reqauth는 승인 게이트를 부르는 요청에 호출자별 공유 키로 HMAC-SHA256 서명을 하고 확인한다.
//
// 서명 대상은 Domain + 호출자 + "\n" + 시각(Unix 초) + "\n" + 메서드 + "\n" + 요청 URI + "\n" + 본문이다.
// MaxSkew 안의 재전송은 막지 않는다. 받는 쪽 동작이 같은 요청을 다시 받아도 안전해야 한다.
package reqauth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	HeaderCaller    = "X-Bot-Loop-Caller"
	HeaderTimestamp = "X-Bot-Loop-Timestamp"
	HeaderSignature = "X-Bot-Loop-Signature"
	Domain          = "bot-loop/request/v1\x00"
	MaxSkew         = 5 * time.Minute
)

// ErrUnauthorized는 인증 실패다. 어느 검사에서 걸렸는지 구분하지 않는다.
var ErrUnauthorized = errors.New("요청 인증 실패")

const redacted = "reqauth.Key(가림)"

// Key는 32바이트 공유 키다. 포인터로 들어 `%d` 같은 서식으로도 값이 나오지 않는다.
type Key struct{ b *[sha256.Size]byte }

func (Key) String() string       { return redacted }
func (Key) GoString() string     { return redacted }
func (Key) LogValue() slog.Value { return slog.StringValue(redacted) }

// ParseKey는 앞뒤 공백을 뺀 16진 64자를 키로 읽는다. 오류에 값을 넣지 않는다.
func ParseKey(s string) (Key, error) {
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != sha256.Size {
		return Key{}, errors.New("요청 서명 키는 16진 64자여야 함")
	}
	return Key{b: (*[sha256.Size]byte)(b)}, nil
}

func signature(k Key, caller, ts, method, uri string, body []byte) string {
	m := hmac.New(sha256.New, k.b[:])
	_, _ = io.WriteString(m, Domain+caller+"\n"+ts+"\n"+method+"\n"+uri+"\n")
	_, _ = m.Write(body)
	return "v1=" + hex.EncodeToString(m.Sum(nil))
}

// Sign은 r에 인증 머리글 셋을 단다. body는 실제로 보내는 본문과 같아야 한다. k는 ParseKey가 만든 값이어야 한다.
func Sign(r *http.Request, body []byte, caller string, k Key, now time.Time) {
	ts := strconv.FormatInt(now.Unix(), 10)
	r.Header.Set(HeaderCaller, caller)
	r.Header.Set(HeaderTimestamp, ts)
	r.Header.Set(HeaderSignature, signature(k, caller, ts, r.Method, r.URL.RequestURI(), body))
}

func single(r *http.Request, name string) (string, bool) {
	v := r.Header.Values(name)
	if len(v) != 1 {
		return "", false
	}
	return v[0], true
}

// Verify는 요청의 서명을 keys에 있는 호출자의 키로 확인하고 호출자 이름을 돌려준다.
func Verify(keys map[string][]Key, r *http.Request, body []byte, now time.Time) (string, error) {
	caller, ok1 := single(r, HeaderCaller)
	ts, ok2 := single(r, HeaderTimestamp)
	sig, ok3 := single(r, HeaderSignature)
	if !ok1 || !ok2 || !ok3 {
		return "", ErrUnauthorized
	}
	at, err := strconv.ParseInt(ts, 10, 64)
	skew := int64(MaxSkew / time.Second)
	if err != nil || at < now.Unix()-skew || at > now.Unix()+skew {
		return "", ErrUnauthorized
	}
	uri := r.RequestURI // 서버가 받은 요청 줄 그대로. 클라이언트 쪽 요청이면 비어 있다
	if uri == "" {
		uri = r.URL.RequestURI()
	}
	for _, k := range keys[caller] {
		if k.b != nil && hmac.Equal([]byte(sig), []byte(signature(k, caller, ts, r.Method, uri, body))) {
			return caller, nil
		}
	}
	return "", ErrUnauthorized
}
