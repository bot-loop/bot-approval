package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func outboxDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func entries(t *testing.T, dir string) []string {
	t.Helper()
	got, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, e := range got {
		names = append(names, e.Name())
	}
	return names
}

func TestDirDelivery_WritesDocument(t *testing.T) {
	dir := outboxDir(t)
	d, err := NewDirDelivery(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := entries(t, dir); len(got) != 0 {
		t.Fatalf("확인용 파일이 남음: %v", got)
	}
	if err := d.Deliver(context.Background(), "prop-0001", []byte(`{"v":2}`)); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("prop-0001"))
	name := hex.EncodeToString(sum[:]) + ".json"
	if got := entries(t, dir); len(got) != 1 || got[0] != name {
		t.Fatalf("파일 %v", got)
	}
	info, err := os.Stat(filepath.Join(dir, name))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("권한 %v %v", info.Mode(), err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(b) != `{"v":2}` {
		t.Fatalf("내용 %q %v", b, err)
	}
}

// halfFile은 절반만 쓰고 오류를 낸다.
type halfFile struct {
	*os.File
	sawFinal *bool
}

func (f halfFile) Write(b []byte) (int, error) {
	n, err := f.File.Write(b[:len(b)/2])
	if m, _ := filepath.Glob(filepath.Join(filepath.Dir(f.Name()), "*.json")); len(m) != 0 {
		*f.sawFinal = true
	}
	return n, errors.Join(err, errors.New("디스크 가득 참"))
}

func TestDirDelivery_WriteFailureLeavesNoDocument(t *testing.T) {
	dir := outboxDir(t)
	sawFinal := false
	d := &dirDelivery{dir: dir, create: func(dir string) (tempFile, error) {
		f, err := os.CreateTemp(dir, tempPattern)
		return halfFile{f, &sawFinal}, err
	}}
	if err := d.Deliver(context.Background(), "prop-0001", []byte(`{"v":2}`)); err == nil {
		t.Fatal("쓰기 실패를 알리지 않음")
	}
	if got := entries(t, dir); len(got) != 0 || sawFinal {
		t.Fatalf("남은 파일 %v, 쓰는 중 최종 이름 %v", got, sawFinal)
	}
}

func TestNewDirDelivery_Rejects(t *testing.T) {
	if _, err := NewDirDelivery(filepath.Join(t.TempDir(), "none")); err == nil {
		t.Error("없는 폴더를 받음")
	}
	file := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewDirDelivery(file); err == nil {
		t.Error("파일을 받음")
	}
	open := outboxDir(t)
	if err := os.Chmod(open, 0o701); err != nil {
		t.Fatal(err)
	}
	if _, err := NewDirDelivery(open); err == nil {
		t.Error("다른 사용자 권한이 있는 폴더를 받음")
	}
	readonly := outboxDir(t)
	if err := os.Chmod(readonly, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(readonly, 0o700) })
	if os.Geteuid() != 0 {
		if _, err := NewDirDelivery(readonly); err == nil {
			t.Error("쓸 수 없는 폴더를 받음")
		}
	}
}
