// Package pgstore는 approval.Store를 Postgres로 구현한다. 선점이 DB에 남아 프로세스가 재시작돼도
// 다시 실행되지 않고, 프로세스가 여럿이어도 제안 행 잠금으로 선점은 한 번만 일어난다.
//
// 표는 저장소의 migrations/ SQL을 마이그레이션 역할로 먼저 적용해 만든다. 이 패키지는 DDL을 실행하지 않는다.
package pgstore

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bot-loop/bot-approval/approval"
)

// Store는 Postgres에 제안 상태를 둔다.
type Store struct{ pool *pgxpool.Pool }

var _ approval.Store = (*Store)(nil)

// Open은 connString(URL 또는 key=value 형식)으로 연결 풀을 열고 표가 있는지 확인한다.
func Open(ctx context.Context, connString string) (*Store, error) {
	pool, err := pgxpool.New(ctx, connString)
	if err != nil {
		return nil, err
	}
	if _, err := pool.Exec(ctx, "SELECT p.card_sha256 FROM approval_proposals p, approval_approvers LIMIT 0"); err != nil {
		pool.Close()
		return nil, fmt.Errorf("제안 표를 읽을 수 없음(연결과 migrations 적용 확인): %w", err)
	}
	return &Store{pool: pool}, nil
}

// Close는 연결 풀을 닫는다.
func (s *Store) Close() { s.pool.Close() }

// inTx는 read committed 트랜잭션에서 f를 돌리고, 오류가 없으면 커밋한다.
// 서버 기본 격리 수준이 더 높으면 잠금을 기다린 쪽이 직렬화 오류를 받으므로 수준을 고정한다.
func (s *Store) inTx(ctx context.Context, f func(tx pgx.Tx) error) error {
	return pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, f)
}

// lock은 제안 행을 트랜잭션 끝까지 잠그고 상태를 읽는다. 같은 제안의 승인과 거절은 여기서 줄을 서고,
// 잠금 뒤의 문장은 앞 트랜잭션이 커밋한 값을 본다.
func lock(ctx context.Context, tx pgx.Tx, id string) (required int, claimed, rejected bool, err error) {
	err = tx.QueryRow(ctx,
		"SELECT required, claimed_at <> 0, rejected_at <> 0 FROM approval_proposals WHERE id=$1 FOR UPDATE", id).
		Scan(&required, &claimed, &rejected)
	if errors.Is(err, pgx.ErrNoRows) {
		err = approval.ErrUnknownProposal
	}
	return required, claimed, rejected, err
}

func (s *Store) Create(ctx context.Context, p approval.Proposal) error {
	tag, err := s.pool.Exec(ctx, `INSERT INTO approval_proposals
(id, action, target, reason, requested_by, bound_sha, expires_at, required, trace_parent, created_at, card_sha256)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) ON CONFLICT (id) DO NOTHING`,
		p.ID, p.Action, p.Target, p.Reason, p.RequestedBy, p.BoundSHA,
		p.ExpiresAt.UnixNano(), p.Required, p.TraceParent, time.Now().UnixNano(), p.CardSHA256)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return approval.ErrDuplicateProposal
	}
	return nil
}

// Get은 한 문장으로 읽어 제안 상태와 승인자 목록이 같은 시점의 값이 되게 한다.
func (s *Store) Get(ctx context.Context, id string) (approval.Record, error) {
	var rec approval.Record
	var expires int64
	p := &rec.Proposal
	err := s.pool.QueryRow(ctx, `SELECT id, action, target, reason, requested_by, bound_sha,
expires_at, required, trace_parent, rejected_by, rejected_at <> 0, claimed_at <> 0, finished_at <> 0, run_err, card_sha256,
ARRAY(SELECT approver FROM approval_approvers WHERE proposal_id = p.id ORDER BY seq)
FROM approval_proposals p WHERE id=$1`, id).Scan(&p.ID, &p.Action, &p.Target, &p.Reason, &p.RequestedBy, &p.BoundSHA,
		&expires, &p.Required, &p.TraceParent, &rec.RejectedBy, &rec.Rejected, &rec.Claimed, &rec.Finished, &rec.RunErr,
		&p.CardSHA256, &rec.Approvers)
	if errors.Is(err, pgx.ErrNoRows) {
		return approval.Record{}, approval.ErrUnknownProposal
	}
	if err != nil {
		return approval.Record{}, err
	}
	p.ExpiresAt = time.Unix(0, expires).UTC()
	return rec, nil
}

func (s *Store) AddApproval(ctx context.Context, id, approver string, at time.Time) (int, bool, error) {
	var approvals int
	var claim bool
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		required, claimed, rejected, err := lock(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM approval_approvers WHERE proposal_id=$1", id).Scan(&approvals); err != nil {
			return err
		}
		switch {
		case claimed:
			return approval.ErrAlreadyExecuted
		case rejected:
			return approval.ErrRejected
		}
		tag, err := tx.Exec(ctx, `INSERT INTO approval_approvers (proposal_id, approver, approved_at, seq)
VALUES ($1,$2,$3,$4) ON CONFLICT (proposal_id, approver) DO NOTHING`, id, approver, at.UnixNano(), approvals+1)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return approval.ErrDuplicateClick
		}
		approvals++
		if approvals < required {
			return nil
		}
		claim = true
		_, err = tx.Exec(ctx, "UPDATE approval_proposals SET claimed_at=$2 WHERE id=$1", id, at.UnixNano())
		return err
	})
	if err != nil {
		// 커밋 실패면 선점이 DB에 남았는지 알 수 없다. 실행하지 않는 쪽으로 false를 돌려준다.
		return approvals, false, err
	}
	return approvals, claim, nil
}

func (s *Store) Reject(ctx context.Context, id, approver string, at time.Time) error {
	return s.inTx(ctx, func(tx pgx.Tx) error {
		_, claimed, rejected, err := lock(ctx, tx, id)
		switch {
		case err != nil:
			return err
		case claimed:
			return approval.ErrAlreadyExecuted
		case rejected:
			return nil
		}
		_, err = tx.Exec(ctx, "UPDATE approval_proposals SET rejected_by=$2, rejected_at=$3 WHERE id=$1",
			id, approver, at.UnixNano())
		return err
	})
}

// Finish는 조건부 갱신 한 문장이라 동시에 불려도 한 번만 성공한다.
func (s *Store) Finish(ctx context.Context, id string, runErr error, at time.Time) error {
	var msg string
	if runErr != nil {
		// text 열은 NUL과 잘못된 UTF-8을 받지 않는다. 오류 문구 때문에 결과 기록이 실패하면 안 된다.
		msg = strings.ReplaceAll(strings.ToValidUTF8(runErr.Error(), "\uFFFD"), "\x00", "\uFFFD")
	}
	tag, err := s.pool.Exec(ctx,
		"UPDATE approval_proposals SET finished_at=$2, run_err=$3 WHERE id=$1 AND claimed_at<>0 AND finished_at=0",
		id, at.UnixNano(), msg)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 1 {
		return nil
	}
	if _, err := s.Get(ctx, id); err != nil {
		return err
	}
	return fmt.Errorf("선점 전이거나 이미 결과가 있음: %s", id)
}
