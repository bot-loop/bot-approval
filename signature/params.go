package signature

import (
	"encoding/json/jsontext"
	"errors"
	"slices"
	"strconv"
)

// Param은 이름과 값 하나다. 필드는 비공개라 문자열·정수·문자열 배열 밖의 값을 만들 수 없다.
type Param struct {
	name   string
	str    string
	num    int64
	list   []string
	isInt  bool
	isList bool
}

// StringParam은 문자열 값 파라미터다.
func StringParam(name, value string) Param { return Param{name: name, str: value} }

// IntParam은 정수 값 파라미터다.
func IntParam(name string, value int64) Param { return Param{name: name, num: value, isInt: true} }

// ListParam은 문자열 배열 값 파라미터다.
func ListParam(name string, items ...string) Param {
	return Param{name: name, list: slices.Clone(items), isList: true}
}

// Name은 파라미터 이름이다.
func (p Param) Name() string { return p.name }

// StringValue는 값이 문자열일 때만 ok다.
func (p Param) StringValue() (string, bool) { return p.str, !p.isInt && !p.isList }

// IntValue는 값이 정수일 때만 ok다.
func (p Param) IntValue() (int64, bool) { return p.num, p.isInt }

// ListValue는 값이 문자열 배열일 때만 ok다. 사본을 돌려준다.
func (p Param) ListValue() ([]string, bool) { return slices.Clone(p.list), p.isList }

// MarshalJSONTo는 이름을 빼고 값만 쓴다. params와 카드가 함께 쓴다.
func (p Param) MarshalJSONTo(enc *jsontext.Encoder) error {
	switch {
	case p.isInt:
		return enc.WriteToken(jsontext.Int(p.num))
	case p.isList:
		if err := enc.WriteToken(jsontext.BeginArray); err != nil {
			return err
		}
		for _, item := range p.list {
			if err := enc.WriteToken(jsontext.String(item)); err != nil {
				return err
			}
		}
		return enc.WriteToken(jsontext.EndArray)
	}
	return enc.WriteToken(jsontext.String(p.str))
}

// Params는 액션 유형 정의의 순서를 지키는 목록이다. map은 순서를 잃으므로 쓰지 않는다.
type Params []Param

// MarshalJSONTo는 적힌 순서대로 객체를 쓴다. nil도 `{}`다.
func (ps Params) MarshalJSONTo(enc *jsontext.Encoder) error {
	if err := enc.WriteToken(jsontext.BeginObject); err != nil {
		return err
	}
	for _, p := range ps {
		if err := enc.WriteToken(jsontext.String(p.name)); err != nil {
			return err
		}
		if err := p.MarshalJSONTo(enc); err != nil {
			return err
		}
	}
	return enc.WriteToken(jsontext.EndObject)
}

var errParamType = errors.New("params는 문자열, 정수, 문자열 배열만 담는 객체여야 함")

// UnmarshalJSONFrom은 순서를 지켜 읽는다. 중복 키는 디코더가 거부한다.
func (ps *Params) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	if dec.PeekKind() != jsontext.KindBeginObject {
		return errParamType
	}
	if _, err := dec.ReadToken(); err != nil {
		return err
	}
	out := Params{}
	for dec.PeekKind() != jsontext.KindEndObject {
		tok, err := dec.ReadToken()
		if err != nil {
			return err
		}
		name := tok.String() // 다음 읽기 전에 복사해야 한다
		switch dec.PeekKind() {
		case jsontext.KindString:
			v, err := dec.ReadToken()
			if err != nil {
				return err
			}
			out = append(out, StringParam(name, v.String()))
		case jsontext.KindNumber:
			var n integer
			if err := n.UnmarshalJSONFrom(dec); err != nil {
				return err
			}
			out = append(out, IntParam(name, int64(n)))
		case jsontext.KindBeginArray:
			items, err := readStrings(dec)
			if err != nil {
				return err
			}
			out = append(out, ListParam(name, items...))
		default:
			return errParamType
		}
	}
	if _, err := dec.ReadToken(); err != nil {
		return err
	}
	*ps = out
	return nil
}

// readStrings는 문자열만 담은 배열을 읽는다.
func readStrings(dec *jsontext.Decoder) ([]string, error) {
	if _, err := dec.ReadToken(); err != nil {
		return nil, err
	}
	var items []string
	for dec.PeekKind() != jsontext.KindEndArray {
		if dec.PeekKind() != jsontext.KindString {
			return nil, errParamType
		}
		v, err := dec.ReadToken()
		if err != nil {
			return nil, err
		}
		items = append(items, v.String())
	}
	if _, err := dec.ReadToken(); err != nil {
		return nil, err
	}
	return items, nil
}

// integer는 10진 정수 표기만 받는 int64다. `-0`, 소수, 지수 표기, int64 밖의 값을 거부한다.
// bot-guard 검증기(serde_json)가 `-0`을 실수로 읽으므로 같은 판정을 낸다.
type integer int64

var errInteger = errors.New("10진 정수가 아님")

// UnmarshalJSONFrom은 json/v2 해석 훅이다.
func (n *integer) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	raw, err := dec.ReadValue()
	if err != nil {
		return err
	}
	v, err := strconv.ParseInt(string(raw), 10, 64)
	if err != nil || string(raw) == "-0" {
		return errInteger
	}
	*n = integer(v)
	return nil
}

// Attachment는 문서에 묶는 첨부 하나다. 바이트는 싣지 않는다.
type Attachment struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}
