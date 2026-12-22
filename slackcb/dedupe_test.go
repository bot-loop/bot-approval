package slackcb

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)

func TestMemDeduper(t *testing.T) {
	ttl := 10 * time.Minute
	d := NewMemDeduper(ttl)
	if !d.Mark("k", t0) {
		t.Fatal("처음 본 키가 거짓")
	}
	if d.Mark("k", t0.Add(time.Minute)) {
		t.Fatal("중복이 참")
	}
	if !d.Mark("k", t0.Add(ttl+time.Second)) {
		t.Fatal("만료 뒤에도 거짓")
	}
	d.Forget("k")
	if !d.Mark("k", t0.Add(ttl+2*time.Second)) {
		t.Fatal("Forget 뒤에도 거짓")
	}
}

func TestMemDeduper_DefaultTTL(t *testing.T) {
	d := NewMemDeduper(0)
	d.Mark("k", t0)
	if d.Mark("k", t0.Add(9*time.Minute)) {
		t.Fatal("기본 ttl 안인데 참")
	}
	if !d.Mark("k", t0.Add(11*time.Minute)) {
		t.Fatal("기본 ttl 뒤인데 거짓")
	}
}

func TestMemDeduper_Concurrent(t *testing.T) {
	d := NewMemDeduper(time.Minute)
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if d.Mark("same", t0) {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("참이 %d번", wins.Load())
	}
}
