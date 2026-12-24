-- 제안 내용 열을 지운다. 0003 다음에 적용한다.
-- bot-migrate: contract after=0003
ALTER TABLE approval_proposals
    DROP COLUMN action,
    DROP COLUMN target,
    DROP COLUMN reason,
    DROP COLUMN requested_by,
    DROP COLUMN bound_sha,
    DROP COLUMN trace_parent;
