package card

import (
	"fmt"
	"strings"
	"unicode"
)

// escape는 화면에 보이지 않는 글자를 `\u{16진}`으로 바꾼다. 원래 있던 `\`는 `\\`로 바꿔 둘을 구분한다.
// 줄바꿈은 남긴다. 줄마다 붙이는 접두사는 호출자가 맡는다.
func escape(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\\':
			b.WriteString(`\\`)
		case r != '\n' && invisible(r):
			fmt.Fprintf(&b, `\u{%x}`, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// escapeInline은 줄바꿈까지 바꾼다. 라벨 자리와 한 줄이어야 하는 값에 쓴다.
func escapeInline(s string) string {
	return strings.ReplaceAll(escape(s), "\n", `\u{a}`)
}

func invisible(r rune) bool {
	return !unicode.IsPrint(r) || unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
}
