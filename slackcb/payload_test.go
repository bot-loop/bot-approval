package slackcb

import (
	"errors"
	"strings"
	"testing"
)

func TestParseBlockAction(t *testing.T) {
	rep := func(old, new string) string { return form(strings.Replace(goodPayload, old, new, 1)) }
	value := `"value":"` + testCard + `:p1"`
	tests := []struct {
		name    string
		body    string
		want    Click
		wantErr bool
	}{
		{"승인", form(goodPayload), Click{ProposalID: "p1", CardSHA256: testCard, Decision: Approve, TeamID: "T1", UserID: "U1", DedupeKey: "A1/T1/U1/approval.approve/1766400000.123456", AppID: "A1"}, false},
		{"거절", rep("approval.approve", "approval.reject"), Click{ProposalID: "p1", CardSHA256: testCard, Decision: Reject, TeamID: "T1", UserID: "U1", DedupeKey: "A1/T1/U1/approval.reject/1766400000.123456", AppID: "A1"}, false},
		{"조직 설치", rep(`"team":{"id":"T1"}`, `"team":null`), Click{ProposalID: "p1", CardSHA256: testCard, Decision: Approve, TeamID: "T1", UserID: "U1", DedupeKey: "A1/T1/U1/approval.approve/1766400000.123456", AppID: "A1"}, false},
		{"팀 정보 없음", rep(`"team":{"id":"T1"},"user":{"id":"U1","team_id":"T1"}`, `"team":null,"user":{"id":"U1"}`), Click{}, true},
		{"다른 type", rep("block_actions", "view_submission"), Click{}, true},
		{"액션 둘", rep(`}]}`, `},{"action_id":"approval.reject","value":"p1","action_ts":"1"}]}`), Click{}, true},
		{"액션 없음", rep(`[{"action_id":"approval.approve","value":"`+testCard+`:p1","action_ts":"1766400000.123456"}]`, `[]`), Click{}, true},
		{"모르는 action_id", rep("approval.approve", "approval.run"), Click{}, true},
		{"value 빈 값", rep(value, `"value":""`), Click{}, true},
		{"해시 없는 옛 형식", rep(value, `"value":"p1"`), Click{}, true},
		{"제안 ID 129바이트", rep(value, `"value":"`+testCard+`:`+strings.Repeat("a", 129)+`"`), Click{}, true},
		{"제안 ID 128바이트", rep(value, `"value":"`+testCard+`:`+strings.Repeat("a", 128)+`"`), Click{ProposalID: strings.Repeat("a", 128), CardSHA256: testCard, Decision: Approve, TeamID: "T1", UserID: "U1", DedupeKey: "A1/T1/U1/approval.approve/1766400000.123456", AppID: "A1"}, false},
		{"user.id 없음", rep(`"user":{"id":"U1",`, `"user":{`), Click{}, true},
		{"action_ts 없음", rep(`,"action_ts":"1766400000.123456"`, ``), Click{}, true},
		{"api_app_id 없음", rep(`"api_app_id":"A1",`, ``), Click{}, true},
		{"payload 없음", "a=b", Click{}, true},
		{"payload 둘", form(goodPayload) + "&" + form(goodPayload), Click{}, true},
		{"깨진 JSON", "payload=%7B", Click{}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseBlockAction([]byte(tc.body))
			if tc.wantErr {
				if !errors.Is(err, ErrBadPayload) {
					t.Fatalf("오류가 아님: %v %+v", err, got)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("got %+v %v, want %+v", got, err, tc.want)
			}
		})
	}
}

func TestParseInteraction(t *testing.T) {
	got, err := ParseInteraction([]byte(goodPayload))
	if err != nil {
		t.Fatal(err)
	}
	want, err := ParseBlockAction([]byte(form(goodPayload)))
	if err != nil || got != want || got.AppID != "A1" {
		t.Fatalf("got %+v, want %+v %v", got, want, err)
	}
	if _, err := ParseInteraction([]byte(form(goodPayload))); !errors.Is(err, ErrBadPayload) {
		t.Fatalf("form을 받음: %v", err)
	}
}
