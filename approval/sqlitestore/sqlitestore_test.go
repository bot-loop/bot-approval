package sqlitestore

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bot-loop/bot-approval/approval"
	"github.com/bot-loop/bot-approval/approval/storetest"
)

var (
	ctx = context.Background()
	t0  = time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
)

func open(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestStoreContract(t *testing.T) {
	storetest.Run(t, func(t *testing.T) approval.Store {
		return storetest.Join(t, open(t, filepath.Join(t.TempDir(), "a.db")), storetest.NewContents())
	})
}

func prop(id string, required int) approval.Proposal {
	return approval.Proposal{
		ID: id, Action: "block_ip", Target: "203.0.113.10", Reason: "rate", RequestedBy: "dev",
		BoundSHA: "abc", ExpiresAt: t0.Add(time.Hour), Required: required,
		TraceParent: "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
	}
}

// gateOn은 s와 제안 원본 c로 게이트를 만들고, Run 호출 횟수를 runs에 센다.
func gateOn(t *testing.T, s *Store, c *storetest.Contents, runs *atomic.Int32) *approval.Gate {
	t.Helper()
	g := approval.New(storetest.Join(t, s, c), func() time.Time { return t0 })
	g.Register("block_ip", approval.Handler{
		Approvers: func(string) bool { return true },
		Run:       func(context.Context, string) error { runs.Add(1); return nil },
	})
	return g
}

func TestRestart_ClaimedNotRerun(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	var runs atomic.Int32
	c := storetest.NewContents()
	s1, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	g := gateOn(t, s1, c, &runs)
	if err := g.Propose(ctx, prop("p1", 1)); err != nil {
		t.Fatal(err)
	}
	if res, err := g.Approve(ctx, "p1", "lead-a", "abc"); err != nil || !res.Executed {
		t.Fatalf("첫 승인: %+v %v", res, err)
	}
	if err := s1.Close(); err != nil {
		t.Fatal(err)
	}

	g2 := gateOn(t, open(t, path), c, &runs)
	if _, err := g2.Approve(ctx, "p1", "lead-b", "abc"); !errors.Is(err, approval.ErrAlreadyExecuted) {
		t.Fatalf("재시작 뒤 승인: %v", err)
	}
	if runs.Load() != 1 {
		t.Fatalf("Run %d회", runs.Load())
	}
}

func TestRestart_ClaimedButUnfinished(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	s1, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	c := storetest.NewContents()
	if err := storetest.Join(t, s1, c).Create(ctx, prop("p1", 1)); err != nil {
		t.Fatal(err)
	}
	if _, claimed, err := s1.AddApproval(ctx, "p1", "lead-a", t0); err != nil || !claimed {
		t.Fatalf("선점: %v %v", claimed, err)
	}
	if err := s1.Close(); err != nil { // Finish 없이 죽은 프로세스를 흉내 낸다
		t.Fatal(err)
	}

	var runs atomic.Int32
	g := gateOn(t, open(t, path), c, &runs)
	if _, err := g.Approve(ctx, "p1", "lead-b", "abc"); !errors.Is(err, approval.ErrAlreadyExecuted) {
		t.Fatalf("선점만 된 제안: %v", err)
	}
	if runs.Load() != 0 {
		t.Fatalf("Run %d회", runs.Load())
	}
}

func TestRestart_PendingKeepsApprovals(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	var runs atomic.Int32
	c := storetest.NewContents()
	s1, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	g1 := gateOn(t, s1, c, &runs)
	if err := g1.Propose(ctx, prop("p1", 2)); err != nil {
		t.Fatal(err)
	}
	if res, err := g1.Approve(ctx, "p1", "lead-a", "abc"); err != nil || res.Approvals != 1 || res.Executed {
		t.Fatalf("첫 승인: %+v %v", res, err)
	}
	if err := s1.Close(); err != nil {
		t.Fatal(err)
	}

	g2 := gateOn(t, open(t, path), c, &runs)
	if _, err := g2.Approve(ctx, "p1", "lead-a", "abc"); !errors.Is(err, approval.ErrDuplicateClick) {
		t.Fatalf("같은 승인자: %v", err)
	}
	if res, err := g2.Approve(ctx, "p1", "lead-b", "abc"); err != nil || !res.Executed {
		t.Fatalf("둘째 승인자: %+v %v", res, err)
	}
	if runs.Load() != 1 {
		t.Fatalf("Run %d회", runs.Load())
	}
}

func TestTwoConnections_ClaimOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	stores := []*Store{open(t, path), open(t, path)}
	if err := storetest.Join(t, stores[0], storetest.NewContents()).Create(ctx, prop("p1", 1)); err != nil {
		t.Fatal(err)
	}
	const n = 16
	var claims atomic.Int32
	errs := make(chan error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, claimed, err := stores[i%2].AddApproval(ctx, "p1", "lead-"+string(rune('a'+i)), t0)
			if claimed {
				claims.Add(1)
			}
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil && !errors.Is(err, approval.ErrAlreadyExecuted) {
			t.Errorf("예상 밖 오류: %v", err)
		}
	}
	if claims.Load() != 1 {
		t.Fatalf("선점 %d회", claims.Load())
	}
}

func userVersion(t *testing.T, path string) int {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close() //nolint:errcheck // 테스트 보조
	var v int
	if err := db.QueryRow("PRAGMA user_version").Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestSchema(t *testing.T) {
	t.Run("새 파일", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "a.db")
		open(t, path)
		if v := userVersion(t, path); v != 3 {
			t.Fatalf("user_version %d", v)
		}
	})
	t.Run("다시 열기", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "a.db")
		s := open(t, path)
		if err := storetest.Join(t, s, storetest.NewContents()).Create(ctx, prop("p1", 1)); err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := open(t, path).Get(ctx, "p1"); err != nil {
			t.Fatalf("데이터가 사라짐: %v", err)
		}
	})
	t.Run("모르는 판", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "a.db")
		db, err := sql.Open("sqlite", "file:"+path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec("PRAGMA user_version=9"); err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(path); err == nil || !strings.Contains(err.Error(), "모르는 스키마 판 9") {
			t.Fatalf("오류 %v", err)
		}
	})
	t.Run("경로에 특수문자", func(t *testing.T) {
		dir := t.TempDir()
		for _, p := range []string{"/a.db?_pragma=x", "/a#b.db", ""} {
			if _, err := Open(dir + p); err == nil {
				t.Fatalf("%q를 받음", p)
			}
		}
		if ents, _ := os.ReadDir(dir); len(ents) != 0 {
			t.Fatalf("파일이 생김: %v", ents)
		}
	})
	t.Run("Required 0", func(t *testing.T) {
		s := open(t, filepath.Join(t.TempDir(), "a.db"))
		if err := storetest.Join(t, s, storetest.NewContents()).Create(ctx, prop("p1", 0)); err == nil {
			t.Fatal("Required 0을 받음")
		}
	})
}

// v1Schema는 card_sha256 열이 생기기 전의 스키마다.
const v1Schema = `
CREATE TABLE proposals (
    id TEXT PRIMARY KEY, action TEXT NOT NULL, target TEXT NOT NULL, reason TEXT NOT NULL,
    requested_by TEXT NOT NULL, bound_sha TEXT NOT NULL, expires_at INTEGER NOT NULL,
    required INTEGER NOT NULL CHECK (required >= 1), trace_parent TEXT NOT NULL, created_at INTEGER NOT NULL,
    rejected_by TEXT NOT NULL DEFAULT '', rejected_at INTEGER NOT NULL DEFAULT 0,
    claimed_at INTEGER NOT NULL DEFAULT 0, finished_at INTEGER NOT NULL DEFAULT 0, run_err TEXT NOT NULL DEFAULT ''
);
CREATE TABLE approvals (
    proposal_id TEXT NOT NULL REFERENCES proposals(id), approver TEXT NOT NULL,
    approved_at INTEGER NOT NULL, seq INTEGER NOT NULL, PRIMARY KEY (proposal_id, approver)
);
INSERT INTO proposals (id, action, target, reason, requested_by, bound_sha, expires_at, required, trace_parent, created_at)
VALUES ('old', 'block_ip', '203.0.113.10', 'rate', 'dev', 'abc', 1, 2, '', 1);
INSERT INTO approvals VALUES ('old', 'lead-a', 1, 1);
PRAGMA user_version = 1;
`

func TestOpen_UpgradesVersion1(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(v1Schema); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	s := open(t, path)
	rec, err := s.Get(ctx, "old")
	if err != nil || rec.CardSHA256 != "" || len(rec.Approvers) != 1 {
		t.Fatalf("기존 제안: %+v %v", rec, err)
	}
	if v := userVersion(t, path); v != 3 {
		t.Fatalf("user_version %d", v)
	}
	p := prop("p1", 1)
	p.CardSHA256 = strings.Repeat("ab", 32)
	if err := storetest.Join(t, s, storetest.NewContents()).Create(ctx, p); err != nil {
		t.Fatal(err)
	}
	if got, err := open(t, path).Get(ctx, "p1"); err != nil || got.CardSHA256 != p.CardSHA256 {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestTimeRoundTrip(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "a.db"))
	p := prop("p1", 1)
	p.ExpiresAt = time.Date(2026, 12, 22, 10, 11, 12, 123456789, time.UTC)
	if err := storetest.Join(t, s, storetest.NewContents()).Create(ctx, p); err != nil {
		t.Fatal(err)
	}
	rec, err := s.Get(ctx, "p1")
	if err != nil {
		t.Fatal(err)
	}
	if !rec.ExpiresAt.Equal(p.ExpiresAt) {
		t.Fatalf("%v != %v", rec.ExpiresAt, p.ExpiresAt)
	}
}

// v2Schema는 제안 내용 열이 있던 판 2 스키마다.
const v2Schema = v1Schema + `
ALTER TABLE proposals ADD COLUMN card_sha256 TEXT NOT NULL DEFAULT '';
PRAGMA user_version = 2;
`

func TestOpen_UpgradesVersion2(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(v2Schema); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	s := open(t, path)
	rec, err := s.Get(ctx, "old")
	if err != nil || rec.ContentSHA256 != "" || len(rec.Approvers) != 1 {
		t.Fatalf("기존 제안: %+v %v", rec, err)
	}
	if v := userVersion(t, path); v != 3 {
		t.Fatalf("user_version %d", v)
	}
	stateColumnsOnly(t, path)
	// 원본에 같은 내용이 있어도 해시를 저장하지 않은 옛 행은 승인되지 않는다.
	c := storetest.NewContents()
	c.Put(approval.Proposal{
		ID: "old", Action: "block_ip", Target: "203.0.113.10", Reason: "rate", RequestedBy: "dev", BoundSHA: "abc",
	})
	var runs atomic.Int32
	if _, err := gateOn(t, s, c, &runs).Approve(ctx, "old", "lead-b", "abc"); !errors.Is(err, approval.ErrProposalChanged) {
		t.Fatalf("옛 행 승인: %v", err)
	}
	if rec, err := s.Get(ctx, "old"); err != nil || len(rec.Approvers) != 1 || runs.Load() != 0 {
		t.Fatalf("옛 행이 바뀜: %+v %v, Run %d회", rec, err, runs.Load())
	}
}

// stateColumnsOnly는 proposals 표에 상태 열만 있는지 본다.
func stateColumnsOnly(t *testing.T, path string) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close() //nolint:errcheck // 테스트 보조
	rows, err := db.Query("SELECT name FROM pragma_table_info('proposals')")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close() //nolint:errcheck // rows.Err가 반복 중 오류를 돌려줌
	var got []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		got = append(got, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	want := []string{
		"card_sha256", "claimed_at", "content_sha256", "created_at", "expires_at", "finished_at",
		"id", "rejected_at", "rejected_by", "required", "run_err",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("열 %v", got)
	}
}

func TestSchema_StateColumnsOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	open(t, path)
	stateColumnsOnly(t, path)
}

func TestStore_KeepsNoContent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	s := open(t, path)
	p, marks := storetest.Marked(t0.Add(time.Hour))
	g := approval.New(storetest.Join(t, s, storetest.NewContents()), func() time.Time { return t0 })
	var runs atomic.Int32
	g.Register(p.Action, approval.Handler{
		Approvers: func(string) bool { return true },
		Run:       func(context.Context, string) error { runs.Add(1); return nil },
	})
	if err := g.Propose(ctx, p); err != nil {
		t.Fatal(err)
	}
	if res, err := g.Approve(ctx, p.ID, "lead-a", p.BoundSHA); err != nil || !res.Executed {
		t.Fatalf("승인: %+v %v", res, err)
	}
	// 연결을 연 채로 읽어야 -wal이 남아 있다.
	var raw []byte
	for _, f := range []string{path, path + "-wal"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		raw = append(raw, b...)
	}
	if !bytes.Contains(raw, []byte("lead-a")) {
		t.Fatal("파일에서 승인자를 찾지 못함")
	}
	for _, m := range marks {
		if bytes.Contains(raw, []byte(m)) {
			t.Errorf("파일에 제안 내용이 있음: %s", m)
		}
	}
}
