// Package card는 signature.Card를 Slack Block Kit 메시지로 만든다. 네트워크를 쓰지 않고 전송하지 않는다.
//
// 모든 글은 plain_text라 링크·굵은 글씨·멘션 표기가 글자 그대로 나온다. 바깥에서 온 문자열은
// 보이지 않는 글자를 바꿔 쓰고, 값의 줄은 `│ `로 시작하거나 라벨 뒤에만 온다.
// 문구, 순서, 이스케이프를 바꾸면 signature.CardTemplate을 올린다.
package card

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bot-loop/bot-approval/signature"
)

const (
	quote = "│ "

	maxSectionBytes = 3000 // Slack의 section 상한은 3000자. 바이트 수는 글자 수보다 작지 않다
	maxBlocks       = 50
	maxTotalBytes   = 40000

	boundaryText = "신뢰 안 됨: 봇이 쓴 이유. 실행 내용은 위쪽만 봄"
)

// ErrTooLarge는 카드가 Slack 상한을 넘는다는 오류다. 줄이거나 생략하지 않는다.
var ErrTooLarge = errors.New("카드가 Slack 상한을 넘음")

// View는 카드 해시에 들지 않는 진행 영역의 값이다.
type View struct {
	ProposalID  string
	RequestedBy string
	Required    int // 0이면 1
	ExpiresAt   time.Time
}

// Message는 Slack 메시지 본문이다.
type Message struct {
	Text   string  `json:"text"` // 알림에 쓰는 대체 문구
	Blocks []Block `json:"blocks"`
}

// Block은 이 카드가 쓰는 Block Kit 블록이다.
type Block struct {
	Type     string   `json:"type"`
	Text     *Text    `json:"text,omitzero"`
	Expand   bool     `json:"expand,omitzero"`
	Elements []Button `json:"elements,omitzero"`
}

// Text는 plain_text 객체다.
type Text struct {
	Type  string `json:"type"`
	Text  string `json:"text"`
	Emoji bool   `json:"emoji"`
}

// Button은 actions 블록의 버튼이다.
type Button struct {
	Type     string `json:"type"`
	Text     Text   `json:"text"`
	ActionID string `json:"action_id"`
	Value    string `json:"value"`
}

func plain(s string) Text { return Text{Type: "plain_text", Text: s} }

// New는 카드 메시지를 만든다. 상한을 넘으면 ErrTooLarge이고 메시지를 돌려주지 않는다.
func New(c signature.Card, v View) (Message, error) {
	sum, err := c.SHA256()
	if err != nil {
		return Message{}, err
	}
	value := ButtonValue(sum, v.ProposalID)
	if _, _, err := ParseButtonValue(value); err != nil {
		return Message{}, fmt.Errorf("제안 ID를 버튼에 담을 수 없음: %w", err)
	}
	title := "승인 요청: " + escapeInline(c.Action.ID)
	header := plain(title)
	blocks := []Block{{Type: "header", Text: &header}}
	blocks = append(blocks, sections(actionLines(c.Action))...)
	blocks = append(blocks, Block{Type: "divider"})
	blocks = append(blocks, sections([]string{boundaryText})...)
	blocks = append(blocks, sections(quoted(escape(c.Untrusted.Reason)))...)
	blocks = append(blocks, Block{Type: "divider"})
	progress := valueLines("요청자", escape(v.RequestedBy))
	progress = append(progress,
		fmt.Sprintf("필요한 승인 수: %d", max(v.Required, 1)),
		"기한: "+v.ExpiresAt.UTC().Format(time.RFC3339),
		"카드 해시: "+sum)
	blocks = append(blocks, sections(progress)...)
	blocks = append(blocks, Block{Type: "actions", Elements: []Button{
		{Type: "button", Text: plain("승인"), ActionID: ActionApprove, Value: value},
		{Type: "button", Text: plain("거절"), ActionID: ActionReject, Value: value},
	}})
	if err := checkLimits(blocks); err != nil {
		return Message{}, err
	}
	return Message{Text: title, Blocks: blocks}, nil
}

func checkLimits(blocks []Block) error {
	total := 0
	for _, b := range blocks {
		if b.Text != nil {
			total += len(b.Text.Text)
		}
		for _, e := range b.Elements {
			total += len(e.Text.Text)
		}
	}
	if len(blocks) > maxBlocks || total > maxTotalBytes {
		return fmt.Errorf("%w: 블록 %d개, 글 %d바이트", ErrTooLarge, len(blocks), total)
	}
	return nil
}

// actionLines는 동작 영역의 줄이다. reason은 받지 않는다.
func actionLines(a signature.CardAction) []string {
	lines := valueLines("설명", escape(a.Description))
	lines = append(lines, "위험도: "+escapeInline(a.Risk), "되돌리기: "+revertText(a))
	lines = append(lines, valueLines("대상", escape(a.Target))...)
	if a.BoundSHA != "" {
		lines = append(lines, "커밋: "+escapeInline(a.BoundSHA))
	}
	lines = append(lines, "정의 버전: "+escapeInline(a.Version))
	for _, p := range a.Params {
		lines = append(lines, paramLines(p)...)
	}
	for _, at := range a.Attachments {
		lines = append(lines, fmt.Sprintf("첨부 %s: %d바이트, SHA-256 %s",
			escapeInline(at.Name), at.Size, escapeInline(at.SHA256)))
	}
	return lines
}

func revertText(a signature.CardAction) string {
	withAction := "가능(액션 " + escapeInline(a.RevertAction) + ")"
	switch a.RevertKind {
	case "none":
		return "불가"
	case "action":
		return withAction
	case "expiry":
		return "만료 때 자동"
	case "action_and_expiry":
		return withAction + ", 만료 때 자동"
	}
	return escapeInline(a.RevertKind)
}

func paramLines(p signature.CardParam) []string {
	name := escapeInline(p.Name)
	if n, ok := p.Value.IntValue(); ok {
		return []string{fmt.Sprintf("%s: %d", name, n)}
	}
	if items, ok := p.Value.ListValue(); ok {
		lines := []string{fmt.Sprintf("%s: %d개", name, len(items))}
		for _, item := range items {
			lines = append(lines, quoted(escape(item))...)
		}
		return lines
	}
	s, _ := p.Value.StringValue()
	return valueLines(name, escape(s))
}

// valueLines는 한 줄 값은 라벨 뒤에 두고, 여러 줄 값은 모든 줄에 접두사를 붙인다.
func valueLines(label, escaped string) []string {
	if !strings.Contains(escaped, "\n") {
		return []string{label + ": " + escaped}
	}
	return append([]string{label + ":"}, quoted(escaped)...)
}

func quoted(escaped string) []string {
	lines := strings.Split(escaped, "\n")
	for i := range lines {
		lines[i] = quote + lines[i]
	}
	return lines
}

// sections는 줄을 section 블록에 담는다. 줄 경계에서 나누고, 한 줄이 상한을 넘으면 글자 경계에서
// 잘라 다음 블록을 접두사로 시작한다.
func sections(lines []string) []Block {
	var blocks []Block
	var cur string
	open := false
	flush := func() {
		text := plain(cur)
		blocks = append(blocks, Block{Type: "section", Text: &text, Expand: true})
		cur, open = "", false
	}
	for _, line := range lines {
		if open && len(cur)+1+len(line) <= maxSectionBytes {
			cur += "\n" + line
			continue
		}
		if open {
			flush()
		}
		for len(line) > maxSectionBytes {
			cut := maxSectionBytes
			for !utf8.RuneStart(line[cut]) {
				cut--
			}
			cur = line[:cut]
			flush()
			line = quote + line[cut:]
		}
		cur, open = line, true
	}
	if open {
		flush()
	}
	return blocks
}
