//go:build integration

// Package pgtest는 통합 시험이 쓰는 Postgres 컨테이너와 새 DB 도우미다.
package pgtest

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

const image = "postgres:18"

var (
	server string // 테스트 서버의 URL. 뒤에 DB 이름을 붙여 쓴다
	dbSeq  atomic.Int32
)

func docker(env []string, args ...string) (string, error) {
	cmd := exec.Command("docker", args...)
	cmd.Env = append(os.Environ(), env...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("docker %s: %w: %s", args[0], err, stderr.String())
	}
	return strings.TrimSpace(string(out)), nil
}

// Run은 이 테스트 실행만 쓰는 Postgres 컨테이너를 띄우고 m을 돌린 뒤 지운다. TestMain에서 부른다.
// Docker가 없으면 건너뛰지 않고 실패한다.
func Run(m *testing.M) (code int) {
	ctx := context.Background()
	fail := func(err error) int {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	password := rand.Text()
	id, err := docker([]string{"POSTGRES_PASSWORD=" + password},
		"run", "-d", "-e", "POSTGRES_PASSWORD", "-p", "127.0.0.1::5432", image,
		"-c", "fsync=off") // 버리는 데이터라 디스크 flush를 기다리지 않는다
	if err != nil {
		return fail(err)
	}
	defer func() {
		if _, err := docker(nil, "rm", "-f", "-v", id); err != nil {
			code = fail(err)
		}
	}()
	addr, err := docker(nil, "port", id, "5432/tcp")
	if err != nil {
		return fail(err)
	}
	server = "postgres://postgres:" + password + "@" + addr + "/"

	// 이미지는 초기화 중에는 TCP를 열지 않아, TCP 접속이 되면 준비가 끝난 것이다.
	deadline := time.Now().Add(3 * time.Minute) // 부하가 큰 기기에서는 시작에 1분이 넘는다
	for {
		conn, err := pgx.Connect(ctx, server+"postgres?sslmode=disable")
		if err == nil {
			if err := conn.Close(ctx); err != nil {
				return fail(err)
			}
			return m.Run()
		}
		if time.Now().After(deadline) {
			logs, logErr := exec.Command("docker", "logs", "--tail", "20", id).CombinedOutput()
			return fail(fmt.Errorf("시험용 Postgres가 준비되지 않음: %w\n%s", errors.Join(err, logErr), logs))
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// Exec는 dsn에 접속해 sql을 실행한다.
func Exec(t *testing.T, dsn, sql string) {
	t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx) //nolint:errcheck // 테스트 보조
	if _, err := conn.Exec(ctx, sql); err != nil {
		t.Fatal(err)
	}
}

// EmptyDB는 표가 없는 새 DB의 DSN을 만든다.
func EmptyDB(t *testing.T) string {
	t.Helper()
	name := fmt.Sprintf("t%d", dbSeq.Add(1))
	Exec(t, server+"postgres?sslmode=disable", "CREATE DATABASE "+name)
	return server + name + "?sslmode=disable"
}

// NewDB는 저장소의 마이그레이션을 적용한 새 DB를 만든다. 저장소 루트에서 두 단계 아래 패키지가 부른다.
func NewDB(t *testing.T) string {
	t.Helper()
	dsn := EmptyDB(t)
	files, err := filepath.Glob("../../migrations/*.sql")
	if err != nil || len(files) == 0 {
		t.Fatalf("마이그레이션 파일 %d개, 오류 %v", len(files), err)
	}
	for _, f := range files {
		sql, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		Exec(t, dsn, string(sql))
	}
	return dsn
}
