-- bot-approval의 제안 상태. 적용은 마이그레이션 역할이 하고 서비스 역할은 DDL 권한이 없다.
-- 시각은 Unix 나노초다. timestamptz는 마이크로초라 만든 제안과 읽은 제안의 기한이 달라진다. 0은 "아직 없음".
CREATE TABLE approval_proposals (
    id            text    PRIMARY KEY,
    action        text    NOT NULL,
    target        text    NOT NULL,
    reason        text    NOT NULL,
    requested_by  text    NOT NULL,
    bound_sha     text    NOT NULL,
    expires_at    bigint  NOT NULL,
    required      integer NOT NULL CHECK (required >= 1),
    trace_parent  text    NOT NULL,
    created_at    bigint  NOT NULL,
    rejected_by   text    NOT NULL DEFAULT '',
    rejected_at   bigint  NOT NULL DEFAULT 0,
    claimed_at    bigint  NOT NULL DEFAULT 0,
    finished_at   bigint  NOT NULL DEFAULT 0,
    run_err       text    NOT NULL DEFAULT ''
);

CREATE TABLE approval_approvers (
    proposal_id text    NOT NULL REFERENCES approval_proposals (id),
    approver    text    NOT NULL,
    approved_at bigint  NOT NULL,
    seq         integer NOT NULL,
    PRIMARY KEY (proposal_id, approver)
);
