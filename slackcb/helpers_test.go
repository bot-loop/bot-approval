package slackcb

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/url"
)

func sign(secret, ts, body string) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("v0:" + ts + ":" + body))
	return "v0=" + hex.EncodeToString(m.Sum(nil))
}

// testCard는 버튼 값에 든 카드 해시 자리다.
const testCard = "abababababababababababababababababababababababababababababababab"

const goodPayload = `{"type":"block_actions","api_app_id":"A1","team":{"id":"T1"},"user":{"id":"U1","team_id":"T1"},"actions":[{"action_id":"approval.approve","value":"` + testCard + `:p1","action_ts":"1766400000.123456"}]}`

func form(payload string) string { return "payload=" + url.QueryEscape(payload) }
