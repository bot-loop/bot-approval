package signature

import (
	"reflect"
	"strings"
	"testing"
)

func TestParams_KeepsDefinitionOrder(t *testing.T) {
	p := validPayload()
	p.Params = Params{StringParam("zone", "z"), IntParam("ttl", 5), StringParam("cidr", "c")}
	raw, err := p.marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"params":{"zone":"z","ttl":5,"cidr":"c"}`) {
		t.Fatalf("순서가 바뀜: %s", raw)
	}
	back, err := parsePayload(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back.Params, p.Params) {
		t.Fatalf("왕복 결과 %+v", back.Params)
	}
}

func TestParam_Accessors(t *testing.T) {
	s, i := StringParam("a", "x"), IntParam("b", 7)
	if v, ok := s.StringValue(); !ok || v != "x" || s.Name() != "a" {
		t.Fatalf("문자열 %q %v", v, ok)
	}
	if _, ok := s.IntValue(); ok {
		t.Fatal("문자열 값을 정수로 읽음")
	}
	if v, ok := i.IntValue(); !ok || v != 7 || i.Name() != "b" {
		t.Fatalf("정수 %d %v", v, ok)
	}
	if _, ok := i.StringValue(); ok {
		t.Fatal("정수 값을 문자열로 읽음")
	}
}
