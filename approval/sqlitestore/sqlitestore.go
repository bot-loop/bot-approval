// Package sqlitestore는 approval.StateStore를 SQLite 파일로 구현한다. 프로세스가 재시작돼도
// 선점한 제안이 다시 실행되지 않고, 같은 파일을 여는 연결이 여럿이어도 선점은 한 번만 일어난다.
package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite" // database/sql 드라이버 "sqlite"

	"github.com/bot-loop/bot-approval/approval"
)

const schemaVersion = 3

const schema = `
CREATE TABLE IF NOT EXISTS proposals (
    id            TEXT PRIMARY KEY,
    expires_at    INTEGER NOT NULL,
    required      INTEGER NOT NULL CHECK (required >= 1),
    created_at    INTEGER NOT NULL,
    rejected_by   TEXT    NOT NULL DEFAULT '',
    rejected_at   INTEGER NOT NULL DEFAULT 0,
    claimed_at    INTEGER NOT NULL DEFAULT 0,
    finished_at   INTEGER NOT NULL DEFAULT 0,
    run_err       TEXT    NOT NULL DEFAULT '',
    card_sha256   TEXT    NOT NULL DEFAULT '',
    content_sha256 TEXT   NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS approvals (
    proposal_id TEXT    NOT NULL REFERENCES proposals(id),
    approver    TEXT    NOT NULL,
    approved_at INTEGER NOT NULL,
    seq         INTEGER NOT NULL,
    PRIMARY KEY (proposal_id, approver)
);
PRAGMA user_version = 3;
`

// upgradeV1은 판 1 파일에 카드 해시 열을 더한다. 그 전에 만든 제안은 해시가 비어 있어 서명되지 않는다.
const upgradeV1 = `
ALTER TABLE proposals ADD COLUMN card_sha256 TEXT NOT NULL DEFAULT '';
PRAGMA user_version = 2;
`

// upgradeV2는 판 2 파일에서 제안 내용 열을 지우고 내용 해시 열을 더한다. 그 전에 만든 제안은 해시가 비어 있어 승인되지 않는다.
const upgradeV2 = `
ALTER TABLE proposals ADD COLUMN content_sha256 TEXT NOT NULL DEFAULT '';
ALTER TABLE proposals DROP COLUMN action;
ALTER TABLE proposals DROP COLUMN target;
ALTER TABLE proposals DROP COLUMN reason;
ALTER TABLE proposals DROP COLUMN requested_by;
ALTER TABLE proposals DROP COLUMN bound_sha;
ALTER TABLE proposals DROP COLUMN trace_parent;
PRAGMA user_version = 3;
`

// Store는 SQLite 파일에 승인 상태를 둔다. 제안 내용은 담지 않는다.
type Store struct{ db *sql.DB }

var _ approval.StateStore = (*Store)(nil)

// Open은 path의 SQLite 파일을 열고 스키마를 준비한다.
// _pragma 값은 SQL로 실행되므로 DSN은 상수 형식으로만 만들고 경로의 ?와 #는 거부한다.
// _txlock=immediate라 모든 트랜잭션이 시작할 때 쓰기 잠금을 잡는다. 확인과 갱신 사이에
// 다른 연결이 끼어들 수 없어, 선점 같은 읽고-쓰기 순서가 경쟁 없이 한 번만 성립한다.
func Open(path string) (*Store, error) {
	if path == "" || strings.ContainsAny(path, "?#") {
		return nil, fmt.Errorf("SQLite 경로에 쓸 수 없는 문자: %q", path)
	}
	dsn := "file:" + path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_txlock=immediate"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	s := &Store{db: db}
	if err := s.prepare(context.Background()); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return s, nil
}

func (s *Store) prepare(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // Commit 뒤에는 무시해도 되는 오류
	var v int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
		return err
	}
	switch v {
	case 0:
		if _, err := tx.ExecContext(ctx, schema); err != nil {
			return err
		}
	case 1:
		if _, err := tx.ExecContext(ctx, upgradeV1+upgradeV2); err != nil {
			return err
		}
	case 2:
		if _, err := tx.ExecContext(ctx, upgradeV2); err != nil {
			return err
		}
	case schemaVersion:
	default:
		return fmt.Errorf("모르는 스키마 판 %d", v)
	}
	return tx.Commit()
}

// Close는 연결을 닫는다.
func (s *Store) Close() error { return s.db.Close() }

func fromNano(n int64) time.Time { return time.Unix(0, n).UTC() }

// inTx는 즉시 잠금 트랜잭션에서 f를 돌리고, 오류가 없으면 커밋한다.
func (s *Store) inTx(ctx context.Context, f func(tx *sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // Commit 뒤에는 무시해도 되는 오류
	if err := f(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// Create는 같은 트랜잭션에서 ID를 먼저 조회한다. 즉시 잠금이라 조회와 삽입 사이에 경쟁이 없어,
// 드라이버 오류 코드에 기대지 않고 중복을 가릴 수 있다.
func (s *Store) Create(ctx context.Context, st approval.State) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		var one int
		err := tx.QueryRowContext(ctx, "SELECT 1 FROM proposals WHERE id=?", st.ID).Scan(&one)
		switch {
		case err == nil:
			return approval.ErrDuplicateProposal
		case !errors.Is(err, sql.ErrNoRows):
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO proposals
(id, expires_at, required, created_at, card_sha256, content_sha256)
VALUES (?,?,?,?,?,?)`,
			st.ID, st.ExpiresAt.UnixNano(), st.Required, time.Now().UnixNano(), st.CardSHA256, st.ContentSHA256)
		return err
	})
}

func (s *Store) Get(ctx context.Context, id string) (approval.State, error) {
	var st approval.State
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		var expires, rejectedAt, claimedAt, finishedAt int64
		err := tx.QueryRowContext(ctx, `SELECT id, expires_at, required, card_sha256, content_sha256,
rejected_by, rejected_at, claimed_at, finished_at, run_err
FROM proposals WHERE id=?`, id).Scan(&st.ID, &expires, &st.Required, &st.CardSHA256, &st.ContentSHA256,
			&st.RejectedBy, &rejectedAt, &claimedAt, &finishedAt, &st.RunErr)
		if errors.Is(err, sql.ErrNoRows) {
			return approval.ErrUnknownProposal
		}
		if err != nil {
			return err
		}
		st.ExpiresAt = fromNano(expires)
		st.Rejected = rejectedAt != 0
		st.Claimed = claimedAt != 0
		st.Finished = finishedAt != 0

		rows, err := tx.QueryContext(ctx, "SELECT approver FROM approvals WHERE proposal_id=? ORDER BY seq", id)
		if err != nil {
			return err
		}
		defer rows.Close() //nolint:errcheck // rows.Err가 반복 중 오류를 돌려줌
		for rows.Next() {
			var who string
			if err := rows.Scan(&who); err != nil {
				return err
			}
			st.Approvers = append(st.Approvers, who)
		}
		return rows.Err()
	})
	if err != nil {
		return approval.State{}, err
	}
	return st, nil
}

func (s *Store) AddApproval(ctx context.Context, id, approver string, at time.Time) (int, bool, error) {
	var approvals int
	var claimed bool
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		var required int
		var claimedAt, rejectedAt int64
		err := tx.QueryRowContext(ctx, "SELECT required, claimed_at, rejected_at FROM proposals WHERE id=?", id).
			Scan(&required, &claimedAt, &rejectedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return approval.ErrUnknownProposal
		}
		if err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM approvals WHERE proposal_id=?", id).Scan(&approvals); err != nil {
			return err
		}
		switch {
		case claimedAt != 0:
			return approval.ErrAlreadyExecuted
		case rejectedAt != 0:
			return approval.ErrRejected
		}
		var one int
		err = tx.QueryRowContext(ctx, "SELECT 1 FROM approvals WHERE proposal_id=? AND approver=?", id, approver).Scan(&one)
		switch {
		case err == nil:
			return approval.ErrDuplicateClick
		case !errors.Is(err, sql.ErrNoRows):
			return err
		}
		approvals++
		if _, err := tx.ExecContext(ctx, "INSERT INTO approvals (proposal_id, approver, approved_at, seq) VALUES (?,?,?,?)",
			id, approver, at.UnixNano(), approvals); err != nil {
			return err
		}
		if approvals < required {
			return nil
		}
		res, err := tx.ExecContext(ctx, "UPDATE proposals SET claimed_at=? WHERE id=? AND claimed_at=0", at.UnixNano(), id)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return fmt.Errorf("선점 갱신 행 수 %d, 오류 %v: %s", n, err, id)
		}
		claimed = true
		return nil
	})
	if err != nil {
		return approvals, false, err
	}
	return approvals, claimed, nil
}

func (s *Store) Reject(ctx context.Context, id, approver string, at time.Time) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		var claimedAt, rejectedAt int64
		err := tx.QueryRowContext(ctx, "SELECT claimed_at, rejected_at FROM proposals WHERE id=?", id).Scan(&claimedAt, &rejectedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return approval.ErrUnknownProposal
		}
		if err != nil {
			return err
		}
		switch {
		case claimedAt != 0:
			return approval.ErrAlreadyExecuted
		case rejectedAt != 0:
			return nil
		}
		_, err = tx.ExecContext(ctx, "UPDATE proposals SET rejected_by=?, rejected_at=? WHERE id=?", approver, at.UnixNano(), id)
		return err
	})
}

func (s *Store) Finish(ctx context.Context, id string, runErr error, at time.Time) error {
	var msg string
	if runErr != nil {
		msg = runErr.Error()
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			"UPDATE proposals SET finished_at=?, run_err=? WHERE id=? AND claimed_at!=0 AND finished_at=0",
			at.UnixNano(), msg, id)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 1 {
			return nil
		}
		var one int
		err = tx.QueryRowContext(ctx, "SELECT 1 FROM proposals WHERE id=?", id).Scan(&one)
		if errors.Is(err, sql.ErrNoRows) {
			return approval.ErrUnknownProposal
		}
		if err != nil {
			return err
		}
		return fmt.Errorf("선점 전이거나 이미 결과가 있음: %s", id)
	})
}
