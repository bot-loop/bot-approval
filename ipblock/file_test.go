package ipblock

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestFileBlocklist(t *testing.T) {
	dir := t.TempDir()
	f := &FileBlocklist{Path: filepath.Join(dir, "block.json")}
	a := netip.MustParsePrefix("203.0.113.10/32")
	b := netip.MustParsePrefix("198.51.100.0/24")

	got, err := f.List(ctx)
	if err != nil || len(got) != 0 {
		t.Fatalf("없는 파일: %v %v", got, err)
	}

	if err := f.Add(ctx, Entry{Prefix: a, ExpiresAt: t0.Add(2 * time.Hour), Reason: "x"}); err != nil {
		t.Fatal(err)
	}
	if err := f.Add(ctx, Entry{Prefix: b, ExpiresAt: t0.Add(time.Hour), Reason: "x"}); err != nil {
		t.Fatal(err)
	}
	got, _ = f.List(ctx)
	if len(got) != 2 || got[0].Prefix != a || !got[0].ExpiresAt.Equal(t0.Add(2*time.Hour)) ||
		got[1].Prefix != b || !got[1].ExpiresAt.Equal(t0.Add(time.Hour)) {
		t.Fatalf("두 항목이 그대로 나오지 않음: %+v", got)
	}

	if err := f.Add(ctx, Entry{Prefix: a, ExpiresAt: t0.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	got, _ = f.List(ctx)
	if len(got) != 2 || !got[0].ExpiresAt.Equal(t0.Add(2*time.Hour)) {
		t.Fatalf("더 이른 만료가 덮어씀: %+v", got)
	}
	if err := f.Add(ctx, Entry{Prefix: a, ExpiresAt: t0.Add(5 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	got, _ = f.List(ctx)
	if len(got) != 2 || !got[0].ExpiresAt.Equal(t0.Add(5*time.Hour)) {
		t.Fatalf("더 늦은 만료로 늘지 않음: %+v", got)
	}

	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Fatalf("임시 파일이 남음: %v", ents)
	}
}

func TestFileBlocklist_Corrupt(t *testing.T) {
	p := filepath.Join(t.TempDir(), "block.json")
	if err := os.WriteFile(p, []byte("{깨짐"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &FileBlocklist{Path: p}
	if _, err := f.List(ctx); err == nil {
		t.Fatal("깨진 파일에서 오류가 나야 함")
	}
	if err := f.Add(ctx, Entry{Prefix: netip.MustParsePrefix("203.0.113.1/32"), ExpiresAt: t0}); err == nil {
		t.Fatal("깨진 파일 위에 덮어쓰면 안 됨")
	}
}

func TestFileBlocklist_Concurrent(t *testing.T) {
	dir := t.TempDir()
	f := &FileBlocklist{Path: filepath.Join(dir, "block.json")}
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p := netip.MustParsePrefix(fmt.Sprintf("203.0.113.%d/32", i))
			if err := f.Add(ctx, Entry{Prefix: p, ExpiresAt: t0}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	got, err := f.List(ctx)
	if err != nil || len(got) != 20 {
		t.Fatalf("20개 기대: %d %v", len(got), err)
	}
}

func TestFileBlocklist_WithRun(t *testing.T) {
	f := &FileBlocklist{Path: filepath.Join(t.TempDir(), "block.json")}
	if err := Run(ctx, f, "203.0.113.0/24", time.Hour, t0); err != nil {
		t.Fatal(err)
	}
	if err := Run(ctx, f, "203.0.113.0/24", 30*time.Minute, t0); !errors.Is(err, ErrReadbackMismatch) {
		t.Fatalf("이미 더 오래 막힌 대역은 ErrReadbackMismatch 기대: %v", err)
	}
	got, err := f.List(ctx)
	if err != nil || len(got) != 1 || !got[0].ExpiresAt.Equal(t0.Add(time.Hour)) {
		t.Fatalf("기존 항목의 만료가 바뀜: %+v %v", got, err)
	}
	if err := Run(ctx, f, "203.0.113.0/24", 2*time.Hour, t0); err != nil {
		t.Fatalf("만료를 늘리는 차단은 성공: %v", err)
	}
}
