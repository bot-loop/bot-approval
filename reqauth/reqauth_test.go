package reqauth

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

var now = time.Unix(1800000000, 0)

const goldenBody = `{"proposal_id":"prop-0001"}`

func key(t *testing.T, pair string) Key {
	t.Helper()
	k, err := ParseKey(strings.Repeat(pair, 32))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func signed(t *testing.T) (*http.Request, map[string][]Key) {
	t.Helper()
	k := key(t, "0b")
	r := httptest.NewRequest(http.MethodPost, "/v1/proposals", nil)
	Sign(r, []byte(goldenBody), "ontology", k, now)
	// runtime도 같은 키를 둬서, 호출자 이름이 서명 대상에서 빠지면 바꿔치기가 통과하게 한다.
	return r, map[string][]Key{"ontology": {k}, "runtime": {k}}
}

// 고정값은 openssl로 다시 계산할 수 있다(docs/gate-api.md).
func TestSign_Golden(t *testing.T) {
	r, keys := signed(t)
	const want = "v1=f3664c7f8674c8481cb04aaef20db9de438be42eb7081727ddda2595d289389f"
	if got := r.Header.Get(HeaderSignature); got != want {
		t.Fatalf("서명 %s", got)
	}
	if r.Header.Get(HeaderCaller) != "ontology" || r.Header.Get(HeaderTimestamp) != "1800000000" {
		t.Fatalf("머리글 %v", r.Header)
	}
	if caller, err := Verify(keys, r, []byte(goldenBody), now); err != nil || caller != "ontology" {
		t.Fatalf("확인: %q %v", caller, err)
	}
}

func TestVerify_RejectsTampering(t *testing.T) {
	cases := map[string]func(r *http.Request, body *[]byte){
		"본문":      func(_ *http.Request, b *[]byte) { *b = []byte(`{"proposal_id":"prop-0002"}`) },
		"경로":      func(r *http.Request, _ *[]byte) { r.RequestURI = "/v1/interactions" },
		"질의":      func(r *http.Request, _ *[]byte) { r.RequestURI = "/v1/proposals?x=1" },
		"메서드":     func(r *http.Request, _ *[]byte) { r.Method = http.MethodPut },
		"시각":      func(r *http.Request, _ *[]byte) { r.Header.Set(HeaderTimestamp, "1800000001") },
		"호출자":     func(r *http.Request, _ *[]byte) { r.Header.Set(HeaderCaller, "runtime") },
		"모르는 호출자": func(r *http.Request, _ *[]byte) { r.Header.Set(HeaderCaller, "other") },
		"서명": func(r *http.Request, _ *[]byte) {
			r.Header.Set(HeaderSignature, strings.ToUpper(r.Header.Get(HeaderSignature)))
		},
		"서명 머리글 둘":  func(r *http.Request, _ *[]byte) { r.Header.Add(HeaderSignature, r.Header.Get(HeaderSignature)) },
		"호출자 머리글 둘": func(r *http.Request, _ *[]byte) { r.Header.Add(HeaderCaller, "ontology") },
		"시각 머리글 둘":  func(r *http.Request, _ *[]byte) { r.Header.Add(HeaderTimestamp, "1800000000") },
		"서명 없음":     func(r *http.Request, _ *[]byte) { r.Header.Del(HeaderSignature) },
	}
	for name, tamper := range cases {
		t.Run(name, func(t *testing.T) {
			r, keys := signed(t)
			body := []byte(goldenBody)
			tamper(r, &body)
			if caller, err := Verify(keys, r, body, now); !errors.Is(err, ErrUnauthorized) || caller != "" {
				t.Fatalf("통과함: %q %v", caller, err)
			}
		})
	}
}

func TestVerify_RejectsStale(t *testing.T) {
	r, keys := signed(t)
	for _, d := range []time.Duration{-MaxSkew, MaxSkew} {
		if _, err := Verify(keys, r, []byte(goldenBody), now.Add(d)); err != nil {
			t.Fatalf("경계 %v: %v", d, err)
		}
	}
	for _, d := range []time.Duration{-MaxSkew - time.Second, MaxSkew + time.Second} {
		if _, err := Verify(keys, r, []byte(goldenBody), now.Add(d)); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("%v 어긋난 요청이 통과함: %v", d, err)
		}
	}
}

func TestVerify_SecondKeyDuringRotation(t *testing.T) {
	r, keys := signed(t)
	keys["ontology"] = []Key{key(t, "0c"), keys["ontology"][0]}
	if _, err := Verify(keys, r, []byte(goldenBody), now); err != nil {
		t.Fatal(err)
	}
	keys["ontology"] = keys["ontology"][:1]
	if _, err := Verify(keys, r, []byte(goldenBody), now); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("지운 키가 통과함: %v", err)
	}
}

// ParseKey를 거치지 않은 영값 키는 어떤 서명도 통과시키지 않는다.
func TestVerify_ZeroKey(t *testing.T) {
	r, _ := signed(t)
	if _, err := Verify(map[string][]Key{"ontology": {{}}}, r, []byte(goldenBody), now); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("영값 키: %v", err)
	}
}

func TestKey_HidesValue(t *testing.T) {
	k := key(t, "ab")
	var log bytes.Buffer
	slog.New(slog.NewJSONHandler(&log, nil)).Info("x", "key", k, "keys", []Key{k})
	out := log.String() + fmt.Sprint(map[string][]Key{"a": {k}})
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x", "%d"} { // 변수로 돌려 vet이 막는 %d도 확인한다
		out += fmt.Sprintf(verb, k)
	}
	for _, leak := range []string{"abab", "171 171", "ABAB"} {
		if strings.Contains(out, leak) {
			t.Fatalf("키 값이 보임: %s", out)
		}
	}
}

func TestParseKey(t *testing.T) {
	if _, err := ParseKey("  " + strings.Repeat("0b", 32) + "\n"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", strings.Repeat("0b", 31), strings.Repeat("0b", 33), strings.Repeat("zz", 32)} {
		_, err := ParseKey(bad)
		if err == nil {
			t.Fatalf("받음: %q", bad)
		}
		if bad != "" && strings.Contains(err.Error(), bad[:8]) {
			t.Fatalf("오류에 값이 있음: %v", err)
		}
	}
}
