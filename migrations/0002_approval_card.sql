-- 승인자에게 보여 준 카드의 해시. 열이 생기기 전 제안은 빈 값이라 서명되지 않는다.
ALTER TABLE approval_proposals ADD COLUMN card_sha256 text NOT NULL DEFAULT '';
