package signature

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bot-loop/bot-approval/approval"
)

var cardDef = ActionDef{
	Action: "create_issue", Version: typeVersion, Description: "이슈를 만든다", Risk: "medium",
	RevertKind: "action", RevertAction: "close_issue",
	Params: []ParamDef{{"title", "string"}, {"labels", "string_list"}, {"ttl", "duration"}},
}

func cardInput() CardInput {
	return CardInput{
		Target: "bot-loop/bot-guard", Reason: "vector",
		Params: Params{StringParam("title", "느린 엔드포인트"), ListParam("labels", "p1", "bug")},
	}
}

func mustCard(t *testing.T, in CardInput) (Card, string) {
	t.Helper()
	c, err := NewCard(cardDef, in)
	if err != nil {
		t.Fatal(err)
	}
	sum, err := c.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	return c, sum
}

func TestCard_SameInputSameHash(t *testing.T) {
	_, a := mustCard(t, cardInput())
	_, b := mustCard(t, cardInput())
	reordered := cardInput()
	slices.Reverse(reordered.Params)
	_, c := mustCard(t, reordered)
	if a != b || a != c || len(a) != 64 {
		t.Fatalf("%s %s %s", a, b, c)
	}
	for name, mutate := range map[string]func(*CardInput){
		"값":     func(in *CardInput) { in.Params[0] = StringParam("title", "다른 값") },
		"배열 순서": func(in *CardInput) { in.Params[1] = ListParam("labels", "bug", "p1") },
		"대상":    func(in *CardInput) { in.Target = "bot-loop/ontology" },
		"reason": func(in *CardInput) {
			in.Reason = "other"
		},
	} {
		in := cardInput()
		mutate(&in)
		if _, got := mustCard(t, in); got == a {
			t.Errorf("%s: 해시가 그대로", name)
		}
	}
}

func TestCard_RejectsUndefinedParam(t *testing.T) {
	for name, params := range map[string]Params{
		"정의에 없음": {StringParam("title", "t"), StringParam("force", "yes")},
		"중복":     {StringParam("title", "t"), StringParam("title", "u")},
	} {
		in := cardInput()
		in.Params = params
		if c, err := NewCard(cardDef, in); !errors.Is(err, ErrCard) || !reflect.DeepEqual(c, Card{}) {
			t.Errorf("%s: %v %+v", name, err, c)
		}
	}
}

func TestCard_ReasonCannotChangeAction(t *testing.T) {
	plain, _ := mustCard(t, cardInput())
	in := cardInput()
	in.Reason = `x"},"action":{"id":"delete_repo","risk":"low` + "\n대상: other/repo"
	forged, _ := mustCard(t, in)
	if !reflect.DeepEqual(plain.Action, forged.Action) || forged.Untrusted.Reason != in.Reason {
		t.Fatalf("동작 영역이 바뀜: %+v", forged)
	}
	raw, err := forged.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	want, err := plain.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	boundary := `,"untrusted":`
	got, _, _ := strings.Cut(string(raw), boundary)
	head, _, _ := strings.Cut(string(want), boundary)
	if got != head {
		t.Fatalf("동작 바이트가 바뀜\n got: %s\nwant: %s", got, head)
	}
}

func TestCard_RejectsInvalidUTF8(t *testing.T) {
	in := cardInput()
	in.Reason = "a\xffb"
	c, err := NewCard(cardDef, in)
	if err != nil {
		t.Fatal(err)
	}
	if sum, err := c.SHA256(); err == nil || sum != "" {
		t.Fatalf("UTF-8이 아닌 값에 해시: %s", sum)
	}
}

func TestNewActionDefs_Rules(t *testing.T) {
	manyDefs := func(n int) []ParamDef {
		var out []ParamDef
		for _, p := range manyParams(n) {
			out = append(out, ParamDef{p.Name(), "int"})
		}
		return out
	}
	good := map[string]func(*ActionDef){
		"기본":                func(*ActionDef) {},
		"description 512":   func(d *ActionDef) { d.Description = strings.Repeat("a", 512) },
		"params 32개":        func(d *ActionDef) { d.Params = manyDefs(32) },
		"none":              func(d *ActionDef) { d.RevertKind, d.RevertAction = "none", "" },
		"expiry":            func(d *ActionDef) { d.RevertKind, d.RevertAction = "expiry", "" },
		"action_and_expiry": func(d *ActionDef) { d.RevertKind = "action_and_expiry" },
		"risk low":          func(d *ActionDef) { d.Risk = "low" },
	}
	for name, mutate := range good {
		d := cardDef
		mutate(&d)
		if _, err := NewActionDefs(d); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	bad := map[string]struct {
		field  string
		mutate func(*ActionDef)
	}{
		"action":           {"action", func(d *ActionDef) { d.Action = "Create" }},
		"version 길이":       {"version", func(d *ActionDef) { d.Version = typeVersion[1:] }},
		"version 대문자":      {"version", func(d *ActionDef) { d.Version = strings.ToUpper(typeVersion) }},
		"description 없음":   {"description", func(d *ActionDef) { d.Description = "" }},
		"description 513":  {"description", func(d *ActionDef) { d.Description = strings.Repeat("a", 513) }},
		"description 줄바꿈":  {"description", func(d *ActionDef) { d.Description = "a\nb" }},
		"risk":             {"risk", func(d *ActionDef) { d.Risk = "critical" }},
		"revert_kind":      {"revert_kind", func(d *ActionDef) { d.RevertKind = "manual" }},
		"revert_action 없음": {"revert_action", func(d *ActionDef) { d.RevertAction = "" }},
		"revert_action 남음": {"revert_action", func(d *ActionDef) { d.RevertKind = "none" }},
		"params 33개":       {"params", func(d *ActionDef) { d.Params = manyDefs(33) }},
		"params name":      {"params", func(d *ActionDef) { d.Params = []ParamDef{{"A", "int"}} }},
		"params type":      {"params", func(d *ActionDef) { d.Params = []ParamDef{{"a", ""}} }},
		"params 중복":        {"params", func(d *ActionDef) { d.Params = []ParamDef{{"a", "int"}, {"a", "string"}} }},
	}
	for name, c := range bad {
		d := cardDef
		c.mutate(&d)
		defs, err := NewActionDefs(d)
		if !errors.Is(err, ErrActionDef) || !strings.HasSuffix(err.Error(), "의 "+c.field) {
			t.Errorf("%s: %v", name, err)
		}
		if _, ok := defs.Get(d.Action, d.Version); ok {
			t.Errorf("%s: 거부한 정의가 남음", name)
		}
	}
	if _, err := NewActionDefs(cardDef, cardDef); !errors.Is(err, ErrActionDef) || !strings.HasSuffix(err.Error(), "의 duplicate") {
		t.Errorf("duplicate: %v", err)
	}
}

func TestActionDefs_Copies(t *testing.T) {
	src := cardDef
	src.Params = slices.Clone(cardDef.Params)
	defs, err := NewActionDefs(src)
	if err != nil {
		t.Fatal(err)
	}
	src.Params[0].Name = "changed"
	got, _ := defs.Get("create_issue", typeVersion)
	got.Params[1].Name = "changed"
	if again, ok := defs.Get("create_issue", typeVersion); !ok || !reflect.DeepEqual(again, cardDef) {
		t.Fatalf("밖에서 정의가 바뀜: %+v", again)
	}
}

func TestParams_ListRules(t *testing.T) {
	items := func(n int) []string {
		var out []string
		for i := range n {
			out = append(out, strings.Repeat("a", i+1))
		}
		return out
	}
	for name, c := range map[string]struct {
		items  []string
		reason string
	}{
		"1개":         {items(1), ""},
		"32개":        {items(32), ""},
		"요소 1024바이트": {[]string{strings.Repeat("a", 1024)}, ""},
		"0개":         {nil, "list_count"},
		"33개":        {items(33), "list_count"},
		"빈 요소":       {[]string{"a", ""}, "list_item"},
		"1025바이트":    {[]string{strings.Repeat("a", 1025)}, "list_item"},
		"제어 문자":      {[]string{"a\nb"}, "list_item"},
		"중복":         {[]string{"a", "a"}, "list_duplicate"},
	} {
		t.Run(name, func(t *testing.T) {
			p := validPayload()
			p.Params = Params{ListParam("labels", c.items...)}
			env, err := testSigner(t).Sign(p)
			if c.reason == "" {
				if err != nil {
					t.Fatal(err)
				}
				if got := decodeAndVerify(t, env).Params; !reflect.DeepEqual(got, p.Params) {
					t.Fatalf("왕복 결과 %+v", got)
				}
				return
			}
			if !errors.Is(err, ErrInvalidPayload) || !strings.HasSuffix(err.Error(), "params "+c.reason) || env != nil {
				t.Fatalf("%v", err)
			}
		})
	}
	raw, err := validPayload().marshal()
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{`[1]`, `[null]`, `[["a"]]`, `[{}]`, `["a",true]`} {
		payload := strings.Replace(string(raw), `"params":{}`, `"params":{"labels":`+bad+`}`, 1)
		if _, err := parsePayload([]byte(payload)); err == nil {
			t.Errorf("%s를 받음", bad)
		}
	}
}

func TestListParam_Copies(t *testing.T) {
	src := []string{"a"}
	p := ListParam("x", src...)
	src[0] = "changed"
	got, ok := p.ListValue()
	got[0] = "changed"
	if again, _ := p.ListValue(); !ok || !slices.Equal(again, []string{"a"}) {
		t.Fatalf("밖에서 값이 바뀜: %v", again)
	}
	if _, ok := p.StringValue(); ok {
		t.Fatal("배열을 문자열로 읽음")
	}
	if _, ok := p.IntValue(); ok {
		t.Fatal("배열을 정수로 읽음")
	}
	if _, ok := StringParam("x", "").ListValue(); ok {
		t.Fatal("문자열을 배열로 읽음")
	}
}

func TestSigner_Card(t *testing.T) {
	p := record().Proposal
	c, err := testSigner(t).Card(p)
	if err != nil {
		t.Fatal(err)
	}
	if sum, err := c.SHA256(); err != nil || sum != p.CardSHA256 {
		t.Fatalf("%s %v", sum, err)
	}
	noDefs := testSigner(t, func(c *Config) { c.Actions = ActionDefs{} })
	if _, err := noDefs.Card(p); !errors.Is(err, ErrActionDef) {
		t.Fatalf("정의 없음: %v", err)
	}
	noSource := testSigner(t, func(c *Config) { c.Action = nil })
	if _, err := noSource.Card(p); !errors.Is(err, ErrNoActionDetail) {
		t.Fatalf("인자 없음: %v", err)
	}
}

// changedTTL은 카드를 만든 뒤 ttl이 바뀐 ActionSource를 가진 서명기다.
func changedTTL(t *testing.T) *Signer {
	t.Helper()
	return testSigner(t, func(c *Config) {
		c.Action = func(approval.Record) (ActionDetail, error) {
			d := testDetail()
			d.Params[1] = IntParam("ttl", 604800)
			return d, nil
		}
	})
}

func TestIssue_RejectsChangedParams(t *testing.T) {
	env, err := changedTTL(t).Issue(record(), t0)
	if !errors.Is(err, approval.ErrCardMismatch) || env != nil {
		t.Fatalf("%v %s", err, env)
	}
}

func TestIssuePolicy_RejectsChangedParams(t *testing.T) {
	env, err := changedTTL(t).IssuePolicy(policyRecord(), t0)
	if !errors.Is(err, approval.ErrCardMismatch) || env != nil {
		t.Fatalf("%v %s", err, env)
	}
}

func TestIssue_RejectsMissingCardHash(t *testing.T) {
	rec := record()
	rec.Proposal.CardSHA256 = ""
	env, err := testSigner(t).Issue(rec, t0)
	if !errors.Is(err, approval.ErrCardMismatch) || env != nil {
		t.Fatalf("%v %s", err, env)
	}
}

// 서명은 맞지만 카드를 만든 값과 서명한 값이 다른 문서를 거부한다.
func TestVerify_RejectsCardMismatch(t *testing.T) {
	defs := testDefs(t)
	v := testVerifier(t, func(c *VerifierConfig) { c.Actions = defs })
	env, err := testSigner(t).Issue(record(), t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(env, t0.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	p := decodeAndVerify(t, env)
	p.Params[1] = IntParam("ttl", 604800)
	changed, err := testSigner(t).Sign(p)
	if err != nil {
		t.Fatal(err)
	}
	_, err = v.Verify(changed, t0.Add(time.Second))
	wantVerifyError(t, err, VerifyError{Code: codeCardMismatch})

	empty := testVerifier(t, func(c *VerifierConfig) { c.Actions = ActionDefs{} })
	_, err = empty.Verify(env, t0.Add(time.Second))
	wantVerifyError(t, err, VerifyError{Code: codeUnknownActionType})
}
