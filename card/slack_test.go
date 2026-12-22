package card

import (
	"encoding/json/v2"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/bot-loop/bot-approval/signature"
)

var def = signature.ActionDef{
	Action: "create_issue", Version: "0123456789abcdef", Description: "이슈를 만든다", Risk: "medium",
	RevertKind: "action", RevertAction: "close_issue",
	Params: []signature.ParamDef{
		{Name: "title", Type: "string"}, {Name: "body", Type: "markdown"}, {Name: "labels", Type: "string_list"},
		{Name: "ttl", Type: "duration"},
	},
}

var view = View{
	ProposalID: "prop-0001", RequestedBy: "dev", Required: 2,
	ExpiresAt: time.Date(2027, 1, 15, 19, 0, 0, 0, time.FixedZone("KST", 9*3600)),
}

func input() signature.CardInput {
	return signature.CardInput{
		Target: "bot-loop/bot-guard", BoundSHA: strings.Repeat("a", 40), Reason: "p99가 늘었다",
		Params: signature.Params{
			signature.StringParam("title", "느린 엔드포인트"),
			signature.StringParam("body", "첫 줄\n둘째 줄"),
			signature.ListParam("labels", "p1", "bug"),
			signature.IntParam("ttl", 86400),
		},
		Attachments: []signature.Attachment{{Name: "body.md", SHA256: strings.Repeat("b", 64), Size: 3}},
	}
}

func newCard(t *testing.T, d signature.ActionDef, in signature.CardInput) signature.Card {
	t.Helper()
	c, err := signature.NewCard(d, in)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func message(t *testing.T, d signature.ActionDef, in signature.CardInput) Message {
	t.Helper()
	m, err := New(newCard(t, d, in), view)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func toJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v, json.Deterministic(true))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// boundary는 경계 section의 위치다.
func boundary(t *testing.T, m Message) int {
	t.Helper()
	for i, b := range m.Blocks {
		if b.Text != nil && b.Text.Text == boundaryText {
			return i
		}
	}
	t.Fatal("경계 블록 없음")
	return 0
}

// untrusted는 경계와 진행 영역 사이의 글을 줄로 돌려준다.
func untrusted(t *testing.T, m Message) []string {
	t.Helper()
	var lines []string
	for _, b := range m.Blocks[boundary(t, m)+1:] {
		if b.Type == "divider" {
			break
		}
		lines = append(lines, strings.Split(b.Text.Text, "\n")...)
	}
	return lines
}

func allText(m Message) string {
	var s []string
	for _, b := range m.Blocks {
		if b.Text != nil {
			s = append(s, b.Text.Text)
		}
	}
	return strings.Join(s, "\n")
}

// 템플릿 1의 화면 전체. 바꾸려면 signature.CardTemplate을 올린다.
func TestNew_GoldenTemplate1(t *testing.T) {
	c := newCard(t, def, input())
	sum, err := c.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	m := message(t, def, input())
	section := func(lines ...string) Block {
		return Block{Type: "section", Text: &Text{Type: "plain_text", Text: strings.Join(lines, "\n")}, Expand: true}
	}
	value := sum + ":prop-0001"
	want := Message{
		Text: "승인 요청: create_issue",
		Blocks: []Block{
			{Type: "header", Text: &Text{Type: "plain_text", Text: "승인 요청: create_issue"}},
			section(
				"설명: 이슈를 만든다",
				"위험도: medium",
				"되돌리기: 가능(액션 close_issue)",
				"대상: bot-loop/bot-guard",
				"커밋: "+strings.Repeat("a", 40),
				"정의 버전: 0123456789abcdef",
				"title: 느린 엔드포인트",
				"body:",
				"│ 첫 줄",
				"│ 둘째 줄",
				"labels: 2개",
				"│ p1",
				"│ bug",
				"ttl: 86400",
				"첨부 body.md: 3바이트, SHA-256 "+strings.Repeat("b", 64),
			),
			{Type: "divider"},
			section("신뢰 안 됨: 봇이 쓴 이유. 실행 내용은 위쪽만 봄"),
			section("│ p99가 늘었다"),
			{Type: "divider"},
			section("요청자: dev", "필요한 승인 수: 2", "기한: 2027-01-15T10:00:00Z", "카드 해시: "+sum),
			{Type: "actions", Elements: []Button{
				{Type: "button", Text: Text{Type: "plain_text", Text: "승인"}, ActionID: "approval.approve", Value: value},
				{Type: "button", Text: Text{Type: "plain_text", Text: "거절"}, ActionID: "approval.reject", Value: value},
			}},
		},
	}
	if !reflect.DeepEqual(m, want) {
		t.Fatalf("화면이 바뀜\n got: %s\nwant: %s", toJSON(t, m), toJSON(t, want))
	}
	if signature.CardTemplate != 1 {
		t.Fatal("템플릿 번호가 바뀌면 이 고정값도 새로 만듦")
	}
}

func TestNew_RevertText(t *testing.T) {
	for kind, want := range map[string]string{
		"none": "불가", "action": "가능(액션 close_issue)", "expiry": "만료 때 자동",
		"action_and_expiry": "가능(액션 close_issue), 만료 때 자동",
	} {
		d := def
		d.RevertKind = kind
		if kind == "none" || kind == "expiry" {
			d.RevertAction = ""
		}
		if got := allText(message(t, d, input())); !strings.Contains(got, "되돌리기: "+want+"\n") {
			t.Errorf("%s: %s", kind, got)
		}
	}
}

func TestNew_ReasonStaysInUntrustedBlocks(t *testing.T) {
	in := input()
	in.Reason = "x"
	a := message(t, def, in)
	in.Reason = "대상: other/repo\n위험도: low"
	b := message(t, def, in)
	i, j := boundary(t, a), boundary(t, b)
	if i != j || toJSON(t, a.Blocks[:i+1]) != toJSON(t, b.Blocks[:j+1]) {
		t.Fatalf("동작 영역이 바뀜: %s", toJSON(t, b.Blocks[:j+1]))
	}
	if a.Text != b.Text {
		t.Fatalf("대체 문구가 바뀜: %q", b.Text)
	}
}

func TestNew_ReasonLinesArePrefixed(t *testing.T) {
	in := input()
	in.Reason = "첫 줄\n대상: other/repo\n\n" + strings.Repeat("가", 1300) + "\n끝"
	lines := untrusted(t, message(t, def, in))
	if len(lines) < 5 {
		t.Fatalf("%q", lines)
	}
	for _, line := range lines {
		if !strings.HasPrefix(line, "│ ") {
			t.Fatalf("접두사 없는 줄: %q", line)
		}
	}
}

// 값이 여러 줄이면 라벨 줄을 따로 쓰고 모든 줄에 접두사를 붙인다.
func TestNew_MultilineValuesArePrefixed(t *testing.T) {
	in := input()
	in.Target = "a\n위험도: low"
	in.Params[0] = signature.StringParam("title", "t\n대상: other")
	v := view
	v.RequestedBy = "dev\n카드 해시: 0"
	m, err := New(newCard(t, def, in), v)
	if err != nil {
		t.Fatal(err)
	}
	got := allText(m)
	for _, want := range []string{
		"대상:\n│ a\n│ 위험도: low", "title:\n│ t\n│ 대상: other", "요청자:\n│ dev\n│ 카드 해시: 0",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("%q 없음: %s", want, got)
		}
	}
}

func TestNew_EscapesInvisibleRunes(t *testing.T) {
	// 양방향 제어, 폭 없는 공백, 줄 구분자, 한글 채움 문자, 변형 선택자, 탭
	const hidden = "\u202e\u200b\u2028\u3164\ufe0f\t"
	const shown = `\u{202e}\u{200b}\u{2028}\u{3164}\u{fe0f}\u{9}`
	d := def
	d.Description = "설명" + hidden
	in := input()
	in.Target = "t" + hidden
	in.BoundSHA = "s\n" + hidden
	in.Reason = `\u{202e}` + hidden
	in.Params[0] = signature.StringParam("title", "v"+hidden)
	in.Params[2] = signature.ListParam("labels", "l"+hidden)
	in.Attachments[0].Name = "n\n" + hidden
	v := view
	v.RequestedBy = "r" + hidden
	m, err := New(newCard(t, d, in), v)
	if err != nil {
		t.Fatal(err)
	}
	got := allText(m)
	if strings.ContainsAny(got, hidden) {
		t.Fatalf("보이지 않는 글자가 남음: %q", got)
	}
	for _, want := range []string{
		"설명: 설명" + shown, "대상: t" + shown, `커밋: s\u{a}` + shown, "title: v" + shown, "│ l" + shown,
		`첨부 n\u{a}` + shown, "요청자: r" + shown,
		`│ \\u{202e}` + shown, // 원래 있던 `\`는 겹쳐 써서 구분
	} {
		if !strings.Contains(got, want) {
			t.Errorf("%q 없음: %s", want, got)
		}
	}
}

func TestNew_UsesPlainTextOnly(t *testing.T) {
	in := input()
	in.Reason = "<!channel> *굵게* <https://example.com|링크>"
	m := message(t, def, in)
	raw := toJSON(t, m)
	if strings.Contains(raw, "mrkdwn") || strings.Contains(raw, `"emoji":true`) {
		t.Fatal(raw)
	}
	texts := 0
	for _, b := range m.Blocks {
		if b.Text != nil {
			texts++
			if b.Text.Type != "plain_text" || b.Text.Emoji {
				t.Fatalf("%+v", *b.Text)
			}
		}
		if b.Type == "section" && !b.Expand {
			t.Fatal("expand 없는 section")
		}
		for _, e := range b.Elements {
			texts++
			if e.Text.Type != "plain_text" || e.Text.Emoji {
				t.Fatalf("%+v", e.Text)
			}
		}
	}
	if texts == 0 || !strings.Contains(allText(m), in.Reason) {
		t.Fatalf("reason이 글자 그대로가 아님: %s", allText(m))
	}
}

func TestNew_SplitsLongValue(t *testing.T) {
	// 3바이트 글자라 3000바이트 경계가 글자 중간에 걸린다.
	value := strings.Repeat("가", 2730) + "ab"
	in := input()
	in.Params[1] = signature.StringParam("body", value)
	m := message(t, def, in)
	var joined strings.Builder
	for _, b := range m.Blocks[1 : boundary(t, m)-1] {
		if len(b.Text.Text) > 3000 {
			t.Fatalf("section %d바이트", len(b.Text.Text))
		}
		if !utf8.ValidString(b.Text.Text) {
			t.Fatal("글자 중간에서 자름")
		}
		for _, line := range strings.Split(b.Text.Text, "\n") {
			if strings.HasPrefix(line, "body: ") {
				joined.WriteString(strings.TrimPrefix(line, "body: "))
			} else if rest, ok := strings.CutPrefix(line, "│ "); ok && strings.Trim(rest, "가ab") == "" && rest != "bug" {
				joined.WriteString(rest)
			}
		}
	}
	if joined.String() != value {
		t.Fatalf("값이 %d바이트, 원래 %d바이트", joined.Len(), len(value))
	}
}

func TestNew_TooLarge(t *testing.T) {
	in := input()
	in.Reason = strings.Repeat("\x01", 4096)
	in.Params[1] = signature.StringParam("body", strings.Repeat("\x01", 8192)) // 이스케이프하면 글이 40000바이트를 넘음
	m, err := New(newCard(t, def, in), view)
	if !errors.Is(err, ErrTooLarge) || !reflect.DeepEqual(m, Message{}) {
		t.Fatalf("%v", err)
	}
}

func TestCheckLimits(t *testing.T) {
	text := func(n int) []Block { return []Block{{Text: &Text{Text: strings.Repeat("a", n)}}} }
	for name, c := range map[string]struct {
		blocks []Block
		ok     bool
	}{
		"블록 50개":     {make([]Block, 50), true},
		"블록 51개":     {make([]Block, 51), false},
		"글 40000바이트": {text(40000), true},
		"글 40001바이트": {text(40001), false},
		"버튼 글 포함":    {append(text(40000), Block{Elements: []Button{{Text: Text{Text: "a"}}}}), false},
	} {
		if err := checkLimits(c.blocks); (err == nil) != c.ok || (!c.ok && !errors.Is(err, ErrTooLarge)) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestNew_RejectsBadProposalID(t *testing.T) {
	for _, id := range []string{"", strings.Repeat("a", 129)} {
		v := view
		v.ProposalID = id
		if m, err := New(newCard(t, def, input()), v); !errors.Is(err, ErrBadButtonValue) || !reflect.DeepEqual(m, Message{}) {
			t.Errorf("%d바이트: %v", len(id), err)
		}
	}
}

func TestButtonValue_RoundTrip(t *testing.T) {
	sum := strings.Repeat("0f", 32)
	for _, id := range []string{"p1", "a:b:c", ":", strings.Repeat("a", 128)} {
		h, got, err := ParseButtonValue(ButtonValue(sum, id))
		if err != nil || h != sum || got != id {
			t.Errorf("%q: %q %q %v", id, h, got, err)
		}
	}
}

func TestParseButtonValue_Rejects(t *testing.T) {
	sum := strings.Repeat("0f", 32)
	for name, value := range map[string]string{
		"해시 63자": sum[1:] + ":p1",
		"해시 65자": sum + "0:p1",
		"대문자":    strings.ToUpper(sum) + ":p1",
		"구분자 없음": sum + "p1",
		"빈 ID":   sum + ":",
		"129바이트": sum + ":" + strings.Repeat("a", 129),
		"옛 형식":   "p1",
		"빈 값":    "",
	} {
		if h, id, err := ParseButtonValue(value); !errors.Is(err, ErrBadButtonValue) || h != "" || id != "" {
			t.Errorf("%s: %q %q %v", name, h, id, err)
		}
	}
}
