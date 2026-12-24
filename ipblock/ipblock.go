// Package ipblock은 IP·대역 차단 핸들러다. 차단 목록에 만료가 있는 항목을 넣고,
// 넣은 뒤 목록을 다시 읽어(readback) 실제로 들어갔는지 확인한다. 어긋나면 실패를 돌려줘
// 게이트가 성공으로 기록하지 않게 한다.
//
// 실제 차단 장치와의 연결은 Blocklist 인터페이스 뒤에 둔다. 이 패키지는 장치를 모른다.
package ipblock

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/bot-loop/bot-approval/approval"
)

// Entry는 차단 목록의 항목 하나다.
type Entry struct {
	Prefix    netip.Prefix `json:"prefix"`
	ExpiresAt time.Time    `json:"expires_at"`
	Reason    string       `json:"reason"` // 넣은 주체
}

// Blocklist는 실제 차단 장치의 목록이다.
type Blocklist interface {
	Add(ctx context.Context, e Entry) error
	List(ctx context.Context) ([]Entry, error)
}

var (
	ErrBadTarget        = errors.New("차단 대상 형식 오류")
	ErrProtectedTarget  = errors.New("차단할 수 없는 대역")
	ErrReadbackMismatch = errors.New("적용 뒤 목록에서 항목을 확인하지 못함")
)

const (
	// maxTTL은 bot-loop/ontology actions/block_ip.yaml의 ttl max(86400초)와 같다.
	// TestMaxTTL_MatchesDefinition이 대조한다.
	maxTTL = 24 * time.Hour
	// entryReason은 Entry.Reason에 넣는 고정 문자열이다. 핸들러가 대상 문자열만 받으므로
	// 제안 ID와의 연결은 실행 기록이 맡는다.
	entryReason = "bot-approval"
	minBitsV4   = 24
	minBitsV6   = 48
)

// Config는 핸들러 설정이다.
type Config struct {
	List      Blocklist
	TTL       time.Duration  // 필수. 0 < TTL <= MaxTTL
	MaxTTL    time.Duration  // 상한을 더 낮출 때만 쓴다. 0이면 24시간, 24시간을 넘으면 New가 실패한다
	Allow     []netip.Prefix // 절대 차단하지 않을 대역(자기 서비스, 사무실 등)
	Approvers func(string) bool
	Now       func() time.Time // nil이면 time.Now
}

type protected struct {
	prefix netip.Prefix
	why    string
}

var protectedRanges = func() []protected {
	var out []protected
	for _, r := range [][2]string{
		{"0.0.0.0/8", "이 네트워크"},
		{"10.0.0.0/8", "사설(RFC 1918)"},
		{"172.16.0.0/12", "사설(RFC 1918)"},
		{"192.168.0.0/16", "사설(RFC 1918)"},
		{"100.64.0.0/10", "CGNAT 공유(RFC 6598)"},
		{"127.0.0.0/8", "루프백"},
		{"169.254.0.0/16", "링크 로컬"},
		{"224.0.0.0/4", "멀티캐스트"},
		{"240.0.0.0/4", "예약"},
		{"255.255.255.255/32", "브로드캐스트"},
		{"::/128", "미지정"},
		{"::1/128", "루프백"},
		{"fc00::/7", "고유 로컬"},
		{"fe80::/10", "링크 로컬"},
		{"ff00::/8", "멀티캐스트"},
	} {
		out = append(out, protected{netip.MustParsePrefix(r[0]), r[1]})
	}
	return out
}()

// New는 게이트에 등록할 핸들러를 만든다. MinApprovals는 2로 고정한다.
func New(c Config) (approval.Handler, error) {
	if c.List == nil {
		return approval.Handler{}, errors.New("ipblock: List 없음")
	}
	if c.Approvers == nil {
		return approval.Handler{}, errors.New("ipblock: Approvers 없음")
	}
	if c.MaxTTL == 0 {
		c.MaxTTL = maxTTL
	}
	if c.MaxTTL > maxTTL {
		return approval.Handler{}, fmt.Errorf("ipblock: MaxTTL %s은 %s 이하여야 함", c.MaxTTL, maxTTL)
	}
	if c.TTL <= 0 || c.TTL > c.MaxTTL {
		return approval.Handler{}, fmt.Errorf("ipblock: TTL %s은 0 초과 %s 이하여야 함", c.TTL, c.MaxTTL)
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	allow := append([]netip.Prefix(nil), c.Allow...)
	return approval.Handler{
		Approvers:    c.Approvers,
		MinApprovals: 2,
		Check:        func(_ context.Context, target string) error { return Check(target, allow) },
		Run: func(ctx context.Context, target string) error {
			return Run(ctx, c.List, target, c.TTL, c.Now())
		},
	}, nil
}

// ParseTarget은 "203.0.113.10" 또는 "203.0.113.0/24"를 대역으로 읽고 Masked()로 정규화한다.
func ParseTarget(s string) (netip.Prefix, error) {
	var p netip.Prefix
	var err error
	if strings.Contains(s, "/") {
		p, err = netip.ParsePrefix(s)
	} else {
		var a netip.Addr
		if a, err = netip.ParseAddr(s); err == nil {
			if a.Zone() != "" {
				return netip.Prefix{}, fmt.Errorf("%w: 존 포함 %q", ErrBadTarget, s)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
	}
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%w: %q", ErrBadTarget, s)
	}
	a := p.Addr()
	if a.Is4In6() {
		bits := p.Bits() - 96
		if bits < 0 {
			return netip.Prefix{}, fmt.Errorf("%w: %q", ErrBadTarget, s)
		}
		p = netip.PrefixFrom(a.Unmap(), bits)
	}
	return p.Masked(), nil
}

// Check는 실행 직전 인자 검사다. 너무 넓은 대역, 보호 대역, 허용 목록과 겹치면 거절한다.
func Check(target string, allow []netip.Prefix) error {
	p, err := ParseTarget(target)
	if err != nil {
		return err
	}
	if p.Addr().Is6() {
		if p.Bits() < minBitsV6 {
			return fmt.Errorf("%w: IPv6 /%d는 너무 넓음(/%d 이상만)", ErrProtectedTarget, p.Bits(), minBitsV6)
		}
	} else if p.Bits() < minBitsV4 {
		return fmt.Errorf("%w: IPv4 /%d는 너무 넓음(/%d 이상만)", ErrProtectedTarget, p.Bits(), minBitsV4)
	}
	for _, r := range protectedRanges {
		if r.prefix.Overlaps(p) {
			return fmt.Errorf("%w: %s(%s)와 겹침", ErrProtectedTarget, r.prefix, r.why)
		}
	}
	for _, a := range allow {
		if a.Overlaps(p) {
			return fmt.Errorf("%w: 허용 목록 %s와 겹침", ErrProtectedTarget, a)
		}
	}
	return nil
}

// Run은 대상을 목록에 넣고, 목록을 다시 읽어 확인한다. Check를 통과한 대상만 받는다.
// New를 거치지 않고 불러도 상한을 넘지 못하게 ttl을 목록에 넣기 전에 검사한다.
// 같은 대역에 만료가 요청보다 늦은 항목이 남아 있으면 ErrReadbackMismatch다. 다른 승인으로
// 들어간 차단일 수 있어 그 항목의 만료를 줄이지 않는다.
func Run(ctx context.Context, l Blocklist, target string, ttl time.Duration, now time.Time) error {
	if ttl <= 0 || ttl > maxTTL {
		return fmt.Errorf("ipblock: TTL %s은 0 초과 %s 이하여야 함", ttl, maxTTL)
	}
	p, err := ParseTarget(target)
	if err != nil {
		return err
	}
	e := Entry{Prefix: p, ExpiresAt: now.Add(ttl).UTC().Truncate(time.Second), Reason: entryReason}
	if err := l.Add(ctx, e); err != nil {
		return err
	}
	got, err := l.List(ctx)
	if err != nil {
		return fmt.Errorf("%w: 목록 다시 읽기 실패: %v", ErrReadbackMismatch, err)
	}
	found := false
	for _, g := range got {
		if g.Prefix != p {
			continue
		}
		if g.ExpiresAt.IsZero() {
			return fmt.Errorf("%w: 만료 없는 항목", ErrReadbackMismatch)
		}
		if g.ExpiresAt.After(e.ExpiresAt) {
			return fmt.Errorf("%w: %s 항목의 만료(%s)가 승인한 만료(%s)보다 늦음", ErrReadbackMismatch, p,
				g.ExpiresAt.UTC().Format(time.RFC3339), e.ExpiresAt.Format(time.RFC3339))
		}
		if g.ExpiresAt.Equal(e.ExpiresAt) {
			found = true
		}
	}
	if !found {
		return fmt.Errorf("%w: %s", ErrReadbackMismatch, p)
	}
	return nil
}
