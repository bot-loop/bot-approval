package signature

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
)

// SeedSize는 ed25519 시드(비밀 키 원본) 길이다.
const SeedSize = 32

// 시드를 읽는 쪽의 오류. 키 값은 오류 문구에 넣지 않는다(해석 오류의 원문에 키 글자가 섞이기 때문).
var (
	ErrSeedFormat = errors.New("시드는 32바이트를 16진 64자 또는 base64url 무패딩 43자로 적어야 함")
	ErrSeedEmpty  = errors.New("시드가 비어 있음")
	ErrSeedMode   = errors.New("시드 파일은 소유자만 읽을 수 있어야 함(0600)")
)

// ParseSeed는 문자열 시드를 해석한다. 앞뒤 공백·줄바꿈은 무시하고,
// 16진 64자 또는 base64url 무패딩 43자만 받는다.
func ParseSeed(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, ErrSeedEmpty
	}
	var (
		b   []byte
		err error
	)
	switch len(s) {
	case 2 * SeedSize:
		b, err = hex.DecodeString(s)
	case base64.RawURLEncoding.EncodedLen(SeedSize):
		b, err = base64.RawURLEncoding.Strict().DecodeString(s)
	default:
		return nil, ErrSeedFormat
	}
	if err != nil || len(b) != SeedSize {
		return nil, ErrSeedFormat
	}
	return b, nil
}

// SeedFromEnv는 환경 변수 name의 값을 시드로 읽는다.
func SeedFromEnv(name string) ([]byte, error) {
	v, ok := os.LookupEnv(name)
	if !ok {
		return nil, fmt.Errorf("환경 변수 %s 없음", name)
	}
	seed, err := ParseSeed(v)
	if err != nil {
		return nil, fmt.Errorf("환경 변수 %s: %w", name, err)
	}
	return seed, nil
}

// SeedFromFile은 파일에서 시드를 읽는다. 그룹·다른 사용자가 읽을 수 있는 파일은 거부한다.
func SeedFromFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("시드 파일 열기 실패: %w", err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("시드 파일 확인 실패: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s: %w", path, ErrSeedMode)
	}
	buf := make([]byte, 256)
	n, err := f.Read(buf)
	if err != nil && n == 0 {
		return nil, fmt.Errorf("%s: %w", path, ErrSeedEmpty)
	}
	seed, err := ParseSeed(string(buf[:n]))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return seed, nil
}
