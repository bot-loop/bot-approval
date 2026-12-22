package ipblock

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
)

// FileBlocklist는 JSON 파일 하나를 차단 목록으로 쓴다. 쓰기는 같은 폴더의 임시 파일에
// 쓰고 Sync한 뒤 Rename한다. 잠금은 같은 프로세스 안에서만 보호한다.
type FileBlocklist struct {
	Path string
	mu   sync.Mutex
}

func (f *FileBlocklist) read() ([]Entry, error) {
	b, err := os.ReadFile(f.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Entry
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("차단 목록 파일 파싱 실패: %w", err)
	}
	return out, nil
}

// List는 파일의 항목을 돌려준다. 파일이 없으면 빈 목록이다.
func (f *FileBlocklist) List(ctx context.Context) ([]Entry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.read()
}

// Add는 항목을 넣는다. 같은 대역이 있으면 만료를 둘 중 늦은 값으로 둔다.
func (f *FileBlocklist) Add(ctx context.Context, e Entry) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	list, err := f.read()
	if err != nil {
		return err
	}
	merged := false
	for i := range list {
		if list[i].Prefix == e.Prefix {
			if e.ExpiresAt.After(list[i].ExpiresAt) {
				list[i].ExpiresAt = e.ExpiresAt
			}
			merged = true
			break
		}
	}
	if !merged {
		list = append(list, e)
	}
	return f.write(list)
}

func (f *FileBlocklist) write(list []Entry) (err error) {
	b, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(f.Path), filepath.Base(f.Path)+".tmp-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()
	if _, err = tmp.Write(b); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), f.Path)
}
