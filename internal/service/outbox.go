package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// Delivery는 서명한 승인 문서를 실행기 쪽으로 넘긴다. 돌아오면 재시작해도 문서가 남아 있어야 한다.
type Delivery interface {
	Deliver(ctx context.Context, proposalID string, envelope []byte) error
}

const tempPattern = ".tmp-*"

type tempFile interface {
	io.WriteCloser
	Sync() error
	Name() string
}

// dirDelivery는 폴더에 `<제안 ID의 SHA-256>.json`을 0600으로 쓴다. 읽는 쪽은 `*.json`만 읽는다.
type dirDelivery struct {
	dir    string
	create func(dir string) (tempFile, error)
}

func createTemp(dir string) (tempFile, error) { return os.CreateTemp(dir, tempPattern) }

// NewDirDelivery는 있는 폴더를 확인한다. 폴더를 만들지 않는다.
func NewDirDelivery(dir string) (Delivery, error) {
	info, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("승인 문서 폴더: %w", err)
	}
	if !info.IsDir() || info.Mode().Perm()&0o007 != 0 {
		return nil, fmt.Errorf("승인 문서 폴더 %s는 다른 사용자 권한이 없는 폴더여야 함", dir)
	}
	probe, err := createTemp(dir)
	if err != nil {
		return nil, fmt.Errorf("승인 문서 폴더에 쓸 수 없음: %w", err)
	}
	if err := errors.Join(probe.Close(), os.Remove(probe.Name())); err != nil {
		return nil, fmt.Errorf("승인 문서 폴더에 쓸 수 없음: %w", err)
	}
	return &dirDelivery{dir: dir, create: createTemp}, nil
}

// Deliver는 임시 파일에 다 쓰고 이름을 바꿔, 읽는 쪽이 반만 쓰인 문서를 보지 않게 한다.
func (d *dirDelivery) Deliver(_ context.Context, proposalID string, envelope []byte) (err error) {
	f, err := d.create(d.dir)
	if err != nil {
		return err
	}
	renamed := false
	defer func() {
		if renamed {
			return
		}
		if rerr := os.Remove(f.Name()); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			err = errors.Join(err, rerr)
		}
	}()
	_, err = f.Write(envelope)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(proposalID))
	if err := os.Rename(f.Name(), filepath.Join(d.dir, hex.EncodeToString(sum[:])+".json")); err != nil {
		return err
	}
	renamed = true
	dir, err := os.Open(d.dir)
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}
