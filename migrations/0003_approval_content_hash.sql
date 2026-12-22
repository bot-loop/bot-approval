-- 제안 내용의 원본은 온톨로지다. 접수한 내용의 해시만 남긴다. 빈 값인 옛 제안은 승인되지 않는다.
ALTER TABLE approval_proposals
    ADD COLUMN content_sha256 text NOT NULL DEFAULT '',
    ALTER COLUMN action DROP NOT NULL,
    ALTER COLUMN target DROP NOT NULL,
    ALTER COLUMN reason DROP NOT NULL,
    ALTER COLUMN requested_by DROP NOT NULL,
    ALTER COLUMN bound_sha DROP NOT NULL,
    ALTER COLUMN trace_parent DROP NOT NULL;
