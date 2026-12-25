# 승인 상태 저장소와 승인 게이트 서비스 계약

- 이슈: #22(제안 내용 저장 제거와 Postgres 저장소 보강), #21(승인 게이트 서비스 실행 파일과 설정)
- 구현 순서: #22 → #21. #21은 #22가 만든 `approval.NewJoinedStore`, `approval.ProposalSource`를 씀
- 기준 코드: main 14f6387
- 그대로 두는 계약: `docs/design/tasks/ba-v2.md`, `docs/design/tasks/ba-v2x.md`의 승인 문서 v2 형식, 카드 정규 표현, 서명 벡터. `signature` 패키지와 `signature/testdata/vectors.json`은 고치지 않음
- 바꾸는 계약: `ba-v2x.md` 「`approval` 패키지」의 저장소 표. SQLite와 Postgres 구현이 상태만 담게 됨
- 같이 읽을 것: `bot-loop/ontology` `docs/decisions/0003-온톨로지-서비스.md`, `bot-loop/bot-runtime` `docs/decisions/0002-공용-런타임.md`, `bot-loop/bot-deploy` `docs/decisions/0006-사내-로컬-동일-배포.md`

## 목표

- bot-approval DB에는 승인 상태와 1회 실행 표시만 둠. 제안 내용의 원본은 온톨로지 제안 기록 하나
- 접수한 뒤 원본의 내용이 바뀌면 그 제안은 승인되지 않음
- 커밋이 오류로 끝난 승인은 실행도 서명도 하지 않음을 시험으로 고정
- 게이트, 저장소, 카드, 서명을 조립한 실행 파일 `approval-gate` 하나로 제안 접수부터 승인 문서 발급까지 돎

## 범위 밖

| 일 | 맡는 곳 |
|---|---|
| 온톨로지 제안 API 서버와 접수 호출 | `ontology#31` |
| Slack Socket Mode 수신과 승인 버튼 전달 | `bot-runtime#33` |
| 액션 정의 파일에서 승인 조건 읽기, `bound_sha` 다시 읽기, 서명 직전 검증 규칙 | #13 |
| 클릭 시점 역할을 온톨로지 권한 API로 확인, `role_at_decision` 기록 | #14 |
| 정책 승인 | #15 |
| 카드와 처리 결과를 Slack에 올리는 일 | `bot-runtime#28`의 게시기 |
| 승인 문서를 받아 실행하는 `bot-guard exec` | `bot-guard`(명령을 만드는 이슈 없음) |
| 서비스 역할 `GRANT` | `bot-deploy#24` |
| 마이그레이션 적용 Job | `bot-deploy#23` |

## 두 이슈가 함께 쓰는 것

```text
온톨로지 ──(제안 ID)──▶ approval-gate ──(내용 읽기)──▶ 온톨로지 제안 API
                          │  카드 생성, 상태 저장
관문 ──(버튼 payload)──▶ │  내용 해시·카드 해시·승인 규칙 확인, 선점, 서명
                          ▼
                    승인 문서 폴더 ──▶ bot-guard 실행기
```

| 타입 | 만드는 이슈 | 쓰는 곳 |
|---|---|---|
| `approval.State`, `approval.StateStore` | #22 | `pgstore`, `sqlitestore` |
| `approval.ProposalSource` | #22 | #21의 `internal/proposalapi`가 구현 |
| `approval.JoinedStore` | #22 | #21의 서비스가 게이트에 넣음 |
| `approval.ErrProposalUnavailable`, `approval.ErrProposalChanged` | #22 | #21이 응답 코드로 바꿈 |
| `storetest.Contents`, `storetest.Join` | #22 | 저장소 시험 전부 |

## #22 제안 내용 저장 제거와 저장소 보강

### DB에 남는 것과 빠지는 것

| 값 | 두는 곳 | 이유 |
|---|---|---|
| `action`, `target`, `reason`, `requested_by`, `bound_sha`, `trace_parent` | 온톨로지. 읽을 때마다 가져옴 | 제안 내용. 원본은 한 곳 |
| `content_sha256`(신규) | DB | 접수한 내용의 해시. 읽은 내용과 비교 |
| `card_sha256` | DB(그대로) | 승인자에게 보여 준 카드 |
| `required`, `expires_at` | DB(그대로) | 접수 때 게이트가 확정한 승인 조건. `required`는 선점과 같은 트랜잭션에서 읽어야 함 |
| 승인자, 거절, 선점, 결과 | DB(그대로) | bot-approval이 원본 |

- 해시를 두는 이유: 카드 해시는 동작, 대상, 인자, `reason`, `bound_sha`를 덮지만 요청자와 `trace_parent`는 덮지 않음. 요청자가 바뀌면 자기 승인 금지가 풀림
- 기한과 승인 수는 원본 값을 다시 읽지 않고 DB 값을 씀. 접수 뒤 원본에서 늘리거나 줄여도 영향 없음
- `run_err`에는 오류 문구가 남음. `Check`를 붙이는 쪽(#13)은 오류 문구에 제안의 값을 넣지 않음

### 공개 인터페이스

`approval/state.go`(신규):

```go
// State는 bot-approval이 원본인 승인 상태다. 제안 내용은 담지 않는다.
type State struct {
	ID            string
	Required      int
	ExpiresAt     time.Time
	CardSHA256    string
	ContentSHA256 string

	Approvers  []string // 승인한 순서
	Rejected   bool
	RejectedBy string
	Claimed    bool
	Finished   bool
	RunErr     string
}

// StateStore는 상태만 보관한다. Create는 State의 앞 다섯 필드만 저장한다.
// 나머지 네 메서드의 규약은 Store와 같다.
type StateStore interface {
	Create(ctx context.Context, s State) error
	Get(ctx context.Context, id string) (State, error)
	AddApproval(ctx context.Context, id, approver string, at time.Time) (approvals int, claimed bool, err error)
	Reject(ctx context.Context, id, approver string, at time.Time) error
	Finish(ctx context.Context, id string, runErr error, at time.Time) error
}

// ProposalSource는 제안 내용의 원본이다. Required, ExpiresAt, CardSHA256은 쓰이지 않는다.
type ProposalSource interface {
	Proposal(ctx context.Context, id string) (Proposal, error)
}

// JoinedStore는 상태와 내용을 합쳐 Store로 보인다. StateStore를 품어 나머지 메서드를 그대로 넘긴다.
type JoinedStore struct{ /* 비공개 */ }
func NewJoinedStore(states StateStore, source ProposalSource) (*JoinedStore, error) // 하나라도 nil이면 오류

// ContentSHA256은 DB에 두지 않는 값의 해시다. UTF-8이 아닌 문자열이 있으면 오류다.
func (p Proposal) ContentSHA256() (string, error)

var (
	ErrProposalUnavailable = errors.New("제안 내용을 읽지 못함")
	ErrProposalChanged     = errors.New("제안 내용이 접수 때와 다름")
)
```

- `Gate`와 `Store` 인터페이스는 바꾸지 않음. `MemStore`는 제안을 통째로 담는 `Store`로 남고 단위 시험에만 씀
- `pgstore.Store`, `sqlitestore.Store`는 `StateStore` 구현으로 바뀜. `Open`, `Close`의 모양은 그대로
- `JoinedStore.Create`: `ContentSHA256`을 계산해 `StateStore.Create`. 계산 오류면 `ErrInvalidProposal`이고 저장하지 않음
- `JoinedStore.Get`: 상태 읽기 → `source.Proposal` → 해시 비교 → `Required`, `ExpiresAt`, `CardSHA256`을 상태 값으로 덮어써 `Record` 반환

### 내용 해시

- SHA-256(`"bot-loop/approval-proposal\0"` + JSON 문자열 배열), 소문자 16진 64자
- 배열 순서: `[ID, Action, Target, Reason, RequestedBy, BoundSHA, TraceParent]`
- 직렬화는 `encoding/json/v2`의 `json.Marshal([]string{...})`. 공백 없음, HTML 문자를 이스케이프하지 않음, 잘못된 UTF-8은 오류
- 배열로 두는 이유: 이어 붙이면 `("ab","c")`와 `("a","bc")`가 같아짐

고정값(`TestContentSHA256_Golden`):

```text
["prop-0001","create_issue","bot-loop/bot-guard","느린 엔드포인트 <b>","person:alice","","00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"]
38cf31cbd0c51ef892237a314d3d07f57362cc7242322bfd4fd53075575dca10
```

### 마이그레이션

`migrations/0003_approval_content_hash.sql`:

```sql
-- 제안 내용의 원본은 온톨로지다. 접수한 내용의 해시만 남긴다. 빈 값인 옛 제안은 승인되지 않는다.
ALTER TABLE approval_proposals
    ADD COLUMN content_sha256 text NOT NULL DEFAULT '',
    ALTER COLUMN action DROP NOT NULL,
    ALTER COLUMN target DROP NOT NULL,
    ALTER COLUMN reason DROP NOT NULL,
    ALTER COLUMN requested_by DROP NOT NULL,
    ALTER COLUMN bound_sha DROP NOT NULL,
    ALTER COLUMN trace_parent DROP NOT NULL;
```

`migrations/0004_drop_proposal_content.sql`: 같은 여섯 열을 `DROP COLUMN`. 첫 SQL 앞에 `-- bot-migrate: contract after=0003`을 적음(#37)

- 파일을 나누는 이유: `bot-deploy#23`이 확장 뒤 축소 순서를 요구함. 0003만 적용된 DB에서도 새 코드가 돎
- 0003과 0004를 같은 배포에 넣어도 됨. 이 표에 쓰는 실행 파일이 아직 나간 적이 없음. #21이 배포된 뒤의 열 삭제는 한 판을 건너서 함
- `bot-migrate`는 처음 배포하는 DB에만 0003과 0004를 함께 적용함. 앞 배포의 기록이 있으면 0003이 그 기록에 있어야 0004를 적용함. `tests/migrations.sh`가 확인함(#37)
- `pgstore.Open`의 확인 질의는 `content_sha256`을 읽음. 0003이 빠진 DB면 시작하지 않음
- 옛 행은 `content_sha256`이 비어 있어 클릭이 `ErrProposalChanged`로 끝남. 새 제안을 만듦
- Postgres의 `DROP COLUMN`은 값을 바로 지우지 않음. 기존 행이 갱신되거나 표를 다시 쓸 때 사라짐. 운영 데이터가 없는 지금은 추가 작업이 없음

SQLite는 스키마 판 3.

- 새 파일: 여섯 열이 없고 `content_sha256 TEXT NOT NULL DEFAULT ''`이 있는 표
- 판 2 파일: `Open`의 같은 트랜잭션에서 열 추가, 여섯 열 `DROP COLUMN`, 판 3. 판 1 파일은 판 2를 거쳐 판 3까지 한 번에 올림
- 판 3 파일은 옛 코드가 `모르는 스키마 판`으로 거부함

### 서비스 역할 권한

`bot-deploy#24`에 넘기는 값. 이 저장소에서는 부여하지 않음.

| 표 | 권한 |
|---|---|
| `approval_proposals` | `SELECT`, `INSERT`, `UPDATE (rejected_by, rejected_at, claimed_at, finished_at, run_err)` |
| `approval_approvers` | `SELECT`, `INSERT` |

- `UPDATE`를 열로 좁히면 서비스 역할이 `required`, `expires_at`, 두 해시를 고치지 못함. `FOR UPDATE`는 열 하나의 `UPDATE` 권한이면 됨

### 오류와 실패 때 동작

| 상황 | 결과 | 승인 상태 |
|---|---|---|
| 원본을 읽지 못함(시간 초과, 5xx, 원본에 없음) | `ErrProposalUnavailable`(원인을 `%w`로 감쌈) | 그대로. 나중에 다시 누르면 이어짐 |
| 원본 내용의 해시가 다름, 저장한 해시가 빈 값 | `ErrProposalChanged` | 그대로. 새 제안을 만듦 |
| 상태 행이 없음 | `ErrUnknownProposal` | 원본을 읽지 않음 |
| `AddApproval`의 커밋이 거부됨 | `claimed=false`와 오류. 실행과 서명 없음 | 되돌아감. 다시 누를 수 있음 |
| 커밋됐지만 응답을 잃음 | 같음 | 선점이 남음. 다음 클릭은 `ErrAlreadyExecuted`이고 새 제안을 만듦 |
| 선점 뒤 원본을 읽지 못함 | `ErrSignFailed` | 처리됨으로 끝남. 다시 서명하지 않음 |

- 앞의 두 오류는 `Gate`가 `refused` 사건을 남기지 않음. 믿을 수 있는 제안 내용과 `trace_parent`가 없어서임. #21의 서비스 로그에 코드가 남음
- 거절 버튼도 원본을 읽어야 처리됨. 원본이 멈춘 동안에는 승인도 되지 않으므로 제안은 기한이 지나 끝남

### 커밋 실패 주입 방법

`approval/pgstore/pgstore_test.go`에 둠. 시제품에서 두 방법 모두 동작을 확인함.

- 커밋 거부: `approval_approvers`의 `INSERT`에 `DEFERRABLE INITIALLY DEFERRED` 제약 트리거를 걸고 함수에서 `RAISE EXCEPTION`. 삽입은 성공하고 `COMMIT`이 오류로 끝남
- 응답 유실: `pgxpool.Config.ConnConfig.DialFunc`이 `net.Conn`을 감쌈. `Write`에 `commit\x00`이 보이면, 다음 `Read`에서 서버 응답을 받은 뒤 연결을 닫고 `io.ErrUnexpectedEOF`를 돌려줌. 풀은 `pgxpool.NewWithConfig`로 만들어 `&Store{pool: pool}`에 넣음

### 파일별 변경

| 파일 | 변경 |
|---|---|
| `approval/state.go`(신규) | 위 인터페이스 |
| `approval/state_test.go`(신규) | 패키지 `approval_test`. 아래 단위 시험 |
| `approval/pgstore/pgstore.go` | `StateStore` 구현, `Create`·`Get`의 열, `Open`의 확인 질의 |
| `approval/pgstore/pgstore_test.go` | `storetest.Join`으로 게이트를 만들도록 고침, 커밋 실패와 스키마 시험 추가 |
| `approval/sqlitestore/sqlitestore.go` | 스키마 판 3, 판 올리기, `Create`·`Get`의 열 |
| `approval/sqlitestore/sqlitestore_test.go` | 같은 도우미 변경, 판 올리기 시험 |
| `approval/storetest/contents.go`(신규) | `Contents`(메모리 원본), `Join` |
| `migrations/0003_approval_content_hash.sql`(신규) | 열 추가, `NOT NULL` 해제 |
| `migrations/0004_drop_proposal_content.sql`(신규) | 여섯 열 삭제 |
| `README.md` | 「저장소」 절. 담는 값, 연결 예(`NewJoinedStore`), 마이그레이션 파일, 서비스 역할 권한 |

`approval/storetest/contents.go`:

```go
type Contents struct{ /* 비공개 */ }                 // 메모리 제안 원본. ProposalSource 구현
func NewContents() *Contents
func (c *Contents) Put(p approval.Proposal)          // 같은 ID면 덮어씀
func Join(t *testing.T, s approval.StateStore, c *Contents) approval.Store // Create가 c에 없는 제안을 넣고 이어서 저장
```

- `storetest.Run`의 단언은 고치지 않음. 두 저장소는 `Join`을 거쳐 지금과 같은 규약 시험을 통과함
- `AGENTS.md`의 검증 순서에 `-tags integration`을 넣는 일은 이슈에서 사람 몫. 구현 PR에서 고치지 않음
- 의존성 추가 없음

### 안전장치별 테스트

안전장치를 빼면 적힌 테스트가 실패해야 함.

| 안전장치 | 빼는 방법 | 실패해야 하는 테스트 |
|---|---|---|
| 커밋 오류 때 실행 금지(저장소) | `pgstore.inTx`가 커밋 오류를 버림 | `TestCommitRejected_NotRun`, `TestCommitReplyLost_NotRun` |
| 커밋 오류 때 실행 금지(반환값) | `AddApproval`이 오류와 함께 `claimed=true`를 돌려줌 | `TestCommitRejected_ReportsNotClaimed` |
| 저장소 오류 때 실행·서명 금지(게이트) | `ApproveCard`가 `AddApproval`의 오류를 무시하고 `claimed`만 봄 | `TestApproveCard_StoreErrorRunsNothing` |
| 접수 뒤 바뀐 내용 거부 | `JoinedStore.Get`의 해시 비교 삭제 | `TestJoinedStore_RefusesChangedContent` |
| 접수 뒤 바뀐 내용 거부 | 해시에서 필드 하나를 뺌 | `TestJoinedStore_RefusesChangedContent/<필드>`, `TestContentSHA256_Golden` |
| 원본 무응답 때 승인 거부 | `source.Proposal`의 오류를 무시하고 상태만으로 `Record`를 만듦 | `TestJoinedStore_SourceDownRefuses` |
| 확정한 승인 조건 유지 | `Required`, `ExpiresAt`, `CardSHA256`을 원본 값으로 둠 | `TestJoinedStore_KeepsStoredConditions` |
| 제안 내용을 DB에 두지 않음 | 0004를 빼거나 내용 열을 더함 | `TestSchema_StateColumnsOnly`, `TestStore_KeepsNoContent` |
| 마이그레이션이 빠진 DB 거부 | `Open`의 확인 질의에서 `content_sha256`을 뺌 | `TestOpen_WithoutContentHash` |
| 옛 행의 승인 거부 | 빈 해시를 통과시킴 | `TestMigrations_OldRowIsRefused`(Postgres), `TestOpen_UpgradesVersion2`(SQLite) |

테스트 내용:

- `TestApproveCard_StoreErrorRunsNothing`: `AddApproval`이 `(1, true, 오류)`를 돌려주는 가짜 저장소. 핸들러를 쓰는 게이트에서는 `Run` 0회, 발급기를 단 게이트에서는 `Issue` 0회. Docker 없이 돎
- `TestCommitRejected_NotRun`: 트리거를 건 뒤 승인하면 오류이고 `Run` 0회. 트리거를 지우고 같은 사람이 다시 누르면 `Run` 1회
- `TestCommitRejected_ReportsNotClaimed`: 같은 트리거에서 `AddApproval`을 직접 부르면 오류와 `claimed=false`
- `TestCommitReplyLost_NotRun`: 승인은 오류, `Run` 0회. 새 연결로 읽은 상태는 `Claimed=true`, `Finished=false`. 다른 사람의 다음 클릭은 `ErrAlreadyExecuted`이고 `Run`은 그대로 0회
- `TestJoinedStore_RefusesChangedContent`: 일곱 필드를 하나씩 바꾼 표. 게이트 클릭이 `ErrProposalChanged`이고 승인자 0명, `Run` 0회
- `TestJoinedStore_KeepsStoredConditions`: 접수 뒤 원본의 `Required`를 2에서 1로, 기한을 하루 뒤로, 카드 해시를 다른 값으로 바꿈. 첫 승인에서 실행되지 않고, 원래 기한이 지나면 `ErrExpired`
- `TestSchema_StateColumnsOnly`: `information_schema.columns`(SQLite는 `PRAGMA table_info`)의 열 집합이 정확히 `id`, `expires_at`, `required`, `created_at`, `rejected_by`, `rejected_at`, `claimed_at`, `finished_at`, `run_err`, `card_sha256`, `content_sha256`
- `TestStore_KeepsNoContent`: 여섯 필드에 서로 다른 표시 문자열을 넣어 접수, 승인, 결과 기록까지 마친 뒤 두 표의 행을 글자로 읽어 표시가 0건. SQLite는 DB 파일과 `-wal` 바이트에서 찾음
- 재시작·풀 둘·겹치는 요청 시험은 지금 이름과 단언을 그대로 둠

### 이슈 완료 조건과 대응

| 조건 | 테스트 |
|---|---|
| bot-approval 표에 제안 내용 열이 없음 | `TestSchema_StateColumnsOnly` |
| 커밋 오류 때 핸들러가 호출되지 않음 | `TestCommitRejected_NotRun`, `TestCommitReplyLost_NotRun`, `TestApproveCard_StoreErrorRunsNothing` |

### 검증 명령

```sh
test -z "$(gofmt -l .)" && go vet -tags integration ./... && golangci-lint run --build-tags=integration
go test -race ./...
go test -race -tags integration ./...
git diff --exit-code origin/main -- signature
```

- 기대 결과: 모두 종료 코드 0, 건너뛴 테스트 없음
- `integration` 시험은 Docker와 `postgres:18` 이미지가 필요하고 CI에서도 돎

### 남는 것

- 온톨로지 제안 API에서 실제로 읽기. `ontology#31`이 열려 있어 여기서는 `ProposalSource`와 메모리 구현으로 시험함. HTTP 구현은 #21
- `AGENTS.md` 검증 순서 변경(사람)
- 위 두 가지가 남으므로 구현 PR은 `Refs #22`로 엶

## #21 승인 게이트 서비스

### 결정

| 항목 | 결정 | 이유 |
|---|---|---|
| 실행 파일 | `cmd/approval-gate` 하나. 제안과 버튼을 HTTP로 받음 | 부르는 쪽이 다른 저장소의 프로세스 둘 |
| 제안 접수 | 요청에는 제안 ID만. 내용은 제안 API에서 읽음 | 내용이 두 길로 들어오면 어느 쪽이 맞는지 판단해야 함. 접수 요청을 위조해도 원본에 있는 제안만 등록됨 |
| 버튼 처리 | 요청 안에서 끝까지 처리하고 결과를 응답 | 메모리 큐에 넣고 200을 주면 재시작 때 클릭이 조용히 사라짐 |
| 요청 인증 | 호출자별 공유 키의 HMAC-SHA256 서명 | 아래 「요청 인증」 |
| 저장소 | `sqlite`(로컬), `postgres`(운영) 중 하나를 반드시 지정 | 기본값이 있으면 운영에서 SQLite로 뜰 수 있음 |
| 승인 문서 전달 | `Delivery` 인터페이스. 첫 구현은 폴더에 파일 쓰기 | `bot-guard`에 문서를 받는 API가 없음 |
| 설정 | 환경 변수. 비밀값은 파일 경로나 환경 변수 이름으로 받음 | `bot-deploy` ADR-0006이 세 배포 대상의 환경 변수 키를 같게 둠 |

- `slackcb.NewHandler`(Slack 서명을 직접 확인하는 입구)는 이 서비스에서 열지 않음. ADR-0002가 수신을 관문의 Socket Mode로 정함. 코드는 그대로 둠
- `slackcb.Worker.Handle`은 요청 처리에서 바로 부름. `Loop`, `Job` 큐, `Deduper`는 쓰지 않음. 같은 클릭이 다시 와도 게이트가 `duplicate_click`, `already_executed`로 거부함

### 요청 인증

Socket Mode 메시지에는 확인할 Slack 서명이 없음. Slack 문서는 인증된 WebSocket으로 받으므로 메시지마다 검증할 필요가 없다고 적음. 그래서 관문이 넘긴 요청은 관문의 신원으로 믿을 수밖에 없고, 호출자를 확인하는 방법이 따로 필요함.

| 방법 | 판단 |
|---|---|
| 호출자별 HMAC 서명(채택) | 쿠버네티스, Compose, 맥에서 같은 설정. 키가 요청에 실리지 않고 본문까지 덮음 |
| 고정 토큰 | 요청마다 토큰이 실려 로그나 프록시에 남으면 그대로 쓸 수 있음 |
| 쿠버네티스 서비스 계정 토큰 | Compose 대상에 없음 |
| mTLS | 세 대상에서 클라이언트 인증서 발급과 교체가 필요. 나중에 HMAC 위에 더할 수 있음 |

서명 규칙:

- 머리글: `X-Bot-Loop-Caller`, `X-Bot-Loop-Timestamp`(Unix 초), `X-Bot-Loop-Signature`(`v1=<소문자 16진 64자>`). 각각 정확히 한 번
- 서명 대상: `"bot-loop/request/v1\0"` + 호출자 + `\n` + 시각 + `\n` + 메서드 + `\n` + 요청 URI(경로와 질의) + `\n` + 본문 바이트
- 키는 32바이트(16진 64자). 호출자마다 하나나 둘. 둘은 교체 기간에 씀
- 시각은 앞뒤 300초까지. 비교는 `hmac.Equal`
- 호출자마다 부를 수 있는 경로가 하나. `ontology`는 제안 접수, `runtime`은 버튼 전달
- 300초 안의 재전송은 막지 않음. 접수는 같은 결과를 돌려주고, 클릭은 `duplicate_click`이나 `already_executed`로 끝남

고정값(`TestSign_Golden`): 키 `0b` 32번 반복, 호출자 `ontology`, 시각 `1800000000`, `POST /v1/proposals`, 본문 `{"proposal_id":"prop-0001"}`

```text
v1=f3664c7f8674c8481cb04aaef20db9de438be42eb7081727ddda2595d289389f
```

키가 새면 생기는 일:

| 키 | 할 수 있는 일 |
|---|---|
| `ontology` | 원본에 있는 제안의 접수. 카드에 보이는 내용은 바꾸지 못함 |
| `runtime` | 아무 Slack 사용자의 클릭을 꾸며 낼 수 있음. 승인 수를 혼자 채울 수 있음 |

- `runtime` 키는 관문만 갖고 모델을 부르는 워커에는 주지 않음. 유출이 의심되면 두 번째 키를 넣고 첫 키를 지운 뒤 재시작

`reqauth` 패키지(공개. `bot-runtime`과 `ontology`가 가져다 씀):

```go
const (
	HeaderCaller    = "X-Bot-Loop-Caller"
	HeaderTimestamp = "X-Bot-Loop-Timestamp"
	HeaderSignature = "X-Bot-Loop-Signature"
	Domain          = "bot-loop/request/v1\x00"
	MaxSkew         = 5 * time.Minute
)

var ErrUnauthorized = errors.New("요청 인증 실패") // 어느 검사에서 걸렸는지 구분하지 않는다

type Key struct{ /* 비공개. String, GoString, LogValue가 값을 가림 */ }
func ParseKey(s string) (Key, error)                 // 앞뒤 공백 제거 뒤 16진 64자. 오류에 값을 넣지 않음

func Sign(r *http.Request, body []byte, caller string, k Key, now time.Time)
func Verify(keys map[string][]Key, r *http.Request, body []byte, now time.Time) (caller string, err error)
```

### HTTP 인터페이스

공통:

- 응답은 `application/json`. 오류 본문은 `{"code":"<코드>"}`뿐이고 오류 문구를 싣지 않음
- 응답은 필드 순서가 정해진 구조체로 씀. `map`을 `encoding/json/v2`로 쓰면 키 순서가 매번 다름
- 인증 실패 401 `unauthorized`, 다른 호출자의 경로 403 `wrong_caller`, 본문 상한 초과 413 `too_large`, 형식 오류 400 `bad_request`
- 요청 본문은 `encoding/json/v2`로 읽음. 접수 요청은 모르는 필드와 중복 키를 거부

#### `POST /v1/proposals`

- 호출자 `ontology`, 본문 4KiB 이하: `{"proposal_id":"prop-0001"}`
- 제안 ID는 `^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`. 승인 문서보다 좁힘. ID가 제안 API의 경로에 들어가므로 `/`와 `..`를 막음
- 호출은 제안이 원본에 커밋된 뒤에 함

처리 순서:

1. `ProposalSource.Proposal`로 내용 읽기
2. `bound_sha`가 비어 있지 않으면 거부. 클릭 시점의 커밋을 다시 읽는 코드가 #13에 있어, 받아도 승인될 수 없음
3. `Signer.Card` → `card.New`. `View.Required`는 규칙 파일의 `min_approvals`
4. `CardSHA256`을 채워 `Gate.Propose`
5. 201과 아래 본문. `message`는 `card.Message` 그대로이고 게시기가 Slack에 올림

```json
{"proposal_id":"prop-0001","card_sha256":"<64자>","message":{"text":"승인 요청: create_issue","blocks":[]}}
```

- 같은 ID가 다시 오면 `Store.Get`으로 확인. 대기 중이고 카드 해시가 같으면 200과 같은 본문. 응답을 잃은 호출자가 다시 불러 카드를 받음

| 상태 | `code` | 조건 |
|---|---|---|
| 404 | `unknown_proposal` | 원본에 없음 |
| 409 | `proposal_conflict` | 같은 ID가 있는데 내용이나 카드가 다름, 이미 선점·거절됨, 기한 지남 |
| 422 | `invalid_proposal` | 원본 응답의 필드 누락·형식, 요청자 규칙 위반, `traceparent` 없음, 카드를 만들 수 없는 인자 |
| 422 | `unknown_action` | 액션 파일에 `(action, version)`이 없음 |
| 422 | `bound_sha_unsupported` | `bound_sha`가 있음 |
| 422 | `card_too_large`, `expired` | `card.ErrTooLarge`, `approval.ErrExpired` |
| 503 | `proposal_unavailable`, `store_unavailable` | 원본이나 DB 오류. 다시 부르면 됨 |

#### `POST /v1/interactions`

- 호출자 `runtime`, 본문 256KiB 이하: Slack `block_actions` payload JSON 그대로. Socket Mode 메시지의 `payload` 값이고 관문은 고치지 않음
- 상한을 256KiB로 두는 이유: payload에 버튼이 달린 원래 메시지가 들어 있고, 카드 글만 40000바이트까지 나옴

처리 순서:

1. `slackcb.ParseInteraction`
2. `api_app_id`가 설정한 승인 앱과 다르면 403 `wrong_app`
3. `<팀 ID>/<사용자 ID>`를 사용자 파일에서 사람 ID로 바꿈. 없으면 403 `unknown_user`
4. `Worker.Handle`
5. `Result.Envelope`가 있으면 `Delivery.Deliver`. `Handle`이 결과 기록 오류를 함께 돌려줘도 전달함

```json
{"outcome":"recorded","code":"","approvals":1,"required":2}
```

| 상태 | `outcome` | `code` | 뜻 |
|---|---|---|---|
| 200 | `recorded` | | 승인을 기록함. 수가 모자람 |
| 200 | `signed` | | 승인 문서를 발급하고 전달함 |
| 200 | `rejected` | | 거절함 |
| 200 | `refused` | `approval.RefusalCode` | 게이트가 거부함 |
| 200 | `failed` | `sign_failed`, `delivery_failed` | 제안이 처리됨으로 끝남. 새 제안이 필요함 |
| 404 | | `unknown_proposal` | 접수하지 않은 제안 |
| 409 | | `proposal_changed` | `ErrProposalChanged` |
| 503 | | `proposal_unavailable`, `role_unavailable`, `store_unavailable` | 판단하지 못함. 다시 누르면 됨. 커밋 응답만 잃은 경우의 다음 클릭은 `already_executed`이고 새 제안이 필요함 |

- 처리 context는 요청에서 떼어 냄: `context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Second)`. 관문이 먼저 끊어도 선점한 제안의 서명과 전달을 마침
- Slack은 3초 안에 응답을 받아야 함. 관문이 기다리는 시간은 `bot-runtime#33`이 정하고, 그 전에 끊은 요청의 결과는 다시 보낸 요청의 `refused`로 알 수 있음

#### `GET /healthz`, `GET /readyz`

- 인증 없음. `healthz`는 늘 200
- `readyz`는 2초 안에 `StateStore.Get(ctx, "")`가 `ErrUnknownProposal`이면 200, 아니면 503. 원본 API는 보지 않음. 원본이 멈추면 모든 복제본이 함께 빠지기 때문

### 제안 API 클라이언트

`internal/proposalapi`:

```go
type Config struct {
	BaseURL string         // https. 루프백 주소만 http 허용
	Key     reqauth.Key    // 호출자 이름은 approval
	Roots   *x509.CertPool // nil이면 시스템 인증서
	Timeout time.Duration  // 0이면 2초
	Now     func() time.Time
}
func New(cfg Config) (*Client, error)
func (c *Client) Proposal(ctx context.Context, id string) (approval.Proposal, error)      // approval.ProposalSource
func (c *Client) Detail(rec approval.Record) (signature.ActionDetail, error)              // signature.ActionSource
```

요청: `GET <BaseURL>/v1/proposals/<ID>`, 빈 본문으로 `reqauth.Sign`. 200 응답:

```json
{"proposal_id":"prop-0001","action_type":"create_issue","action_type_version":"0123456789abcdef",
 "target":"bot-loop/bot-guard","params":{"title":"느린 엔드포인트","labels":["p1"]},"attachments":[],
 "reason":"p95 3초","bound_sha":"","requested_by":"bot:ops-board","on_behalf_of":"person:alice",
 "expires_at":1800003600,"traceparent":"00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"}
```

- 이 형식은 `ontology#31`에 요청하는 값. 이름은 온톨로지 `Proposal` 객체의 속성을 따르고 `target`, `attachments`, `traceparent`를 더함. `ontology#31`이 다르게 정하면 이 패키지만 고침
- 열두 필드 모두 필수, `null` 거부, 중복 키 거부. 모르는 필드는 무시함. 원본이 `status` 같은 속성을 더해도 멈추지 않음
- `params`는 `signature.Params`, `attachments`는 `signature.Attachment`로 읽음. `expires_at`은 Unix 초
- 응답의 `proposal_id`가 요청한 ID와 다르면 `ErrInvalidProposal`
- 응답 본문 256KiB 상한. 리다이렉트를 따라가지 않음
- 404는 `approval.ErrUnknownProposal`, 형식 오류는 `approval.ErrInvalidProposal`, 그 밖은 상태 코드만 적은 오류. 응답 본문을 오류에 넣지 않음
- 다시 시도하지 않음. 마지막 승인 클릭 하나에 읽기가 3번(게이트 확인, 선점 뒤 확인, 인자)이고 `create_issue`는 소유 팀 확인까지 4번, `close_issue`는 이슈 조회까지 5번. 뒤의 두 번이 실패하면 새 제안이 필요함

요청자 규칙(`Proposal.RequestedBy`):

| `requested_by` | `on_behalf_of` | 결과 |
|---|---|---|
| `bot:<id>` | `person:<id>` | `on_behalf_of` |
| `bot:<id>` | 빈 값 | `requested_by` |
| `person:<id>` | 빈 값이나 같은 값 | `requested_by` |
| 그 밖 | | `ErrInvalidProposal` |

- 게이트는 요청자 하나만 비교함. 사람 둘이 섞인 제안을 받으면 둘 중 하나의 자기 승인을 놓치므로 거부

### 클릭한 사람의 역할 확인

`approval/roles.go`(신규):

```go
// RoleChecker는 클릭 시점에 approver가 이 제안을 승인하거나 거절할 수 있는지 판단한다.
// 권한이 없으면 ErrNotAllowed, 판단하지 못하면 그 밖의 오류다.
type RoleChecker interface {
	CheckApprover(ctx context.Context, p Proposal, approver string) error
}

var ErrRoleUnavailable = errors.New("승인 역할을 확인하지 못함")

type Handler struct {
	// 기존 필드, 이어서
	Roles RoleChecker // 있으면 Approvers를 보지 않는다
}
```

- 게이트의 승인과 거절이 같은 함수로 판단함. `Roles`가 있으면 `CheckApprover`, 없으면 지금의 `Approvers`. 둘 다 없으면 `ErrNotAllowed`
- 이슈 대상의 소유 팀(#30): `create_issue`, `close_issue`는 위 판단에 더해 대상의 소유 팀 구성원인지도 봄(`internal/service/owners.go`의 `ownerRoles`)
  - 찾는 순서는 `bot-loop/ontology` `docs/design/domain-ontology.md` 「Issue의 소유 팀」. 값이 없으면 `ErrOwnerUnknown`(`ErrNotAllowed`를 감쌈, 코드 `owner_unknown`)
  - 인자는 `Signer.Card`로 다시 만든 카드에서 읽고 해시가 접수 때와 다르면 `ErrProposalChanged`. 그래서 이슈 액션의 클릭은 원본을 한 번 더 읽음
  - `close_issue`의 이슈는 `internal/proposalapi/issue.go`가 읽음(#35). 온톨로지 API는 질의와 제안을 함께 맡는 서비스 하나라 제안 API의 주소와 키를 그대로 씀. 형식은 `docs/gate-api.md` 「이슈 조회 API 응답 형식」이고 `ontology#27`에 요청하는 값
  - 이 두 액션은 규칙 파일로 끌 수 없음. 정의에서 `role_scope`를 읽는 일은 #13
- `ErrNotAllowed`가 아닌 오류는 `ErrRoleUnavailable`로 감싸 거부하고 `refused` 사건을 남김
- 이 서비스의 구현은 규칙 파일의 목록을 보는 `fileRoles`. 온톨로지 권한 API 구현과 `role_at_decision`은 #14
- `approval.RefusalCode(err error) string`(신규, `approval/event.go`): `botrecord`의 코드 표를 옮기고 `role_unavailable`, `expired`를 더함. `botrecord`는 이 함수를 부르고 지금 남기는 값은 그대로

### 승인 문서 전달

```go
// Delivery는 서명한 승인 문서를 실행기 쪽으로 넘긴다. 돌아오면 재시작해도 문서가 남아 있어야 한다.
type Delivery interface {
	Deliver(ctx context.Context, proposalID string, envelope []byte) error
}
```

`dirDelivery`(`internal/service/outbox.go`):

- 파일 이름 `<제안 ID의 SHA-256 16진>.json`, 내용은 봉투 바이트 그대로, 권한 0600
- 같은 폴더의 `.tmp-*`에 쓰고 `fsync` → `rename` → 폴더 `fsync`
- 시작할 때 폴더가 있고 쓸 수 있으며 다른 사용자(other) 권한이 없는지 확인. 폴더를 만들지 않음
- 읽는 쪽 규칙(`bot-guard`에 요청): `*.json`만 읽고, 실행 저장소에 선점을 남긴 뒤 지움. 두 프로세스는 같은 UID로 돎
- 전달에 실패하면 `failed`, `delivery_failed`. 문서를 다시 만들지 않음
- 폴더는 한 서버 안의 전달 방법. `bot-guard`가 HTTP로 받게 되면 `Delivery` 구현을 하나 더 만들어 바꿈. 그 전에는 `approval-gate`와 실행기를 같은 노드에 둠

### 설정

| 키 | 필수 | 형식 |
|---|---|---|
| `APPROVAL_LISTEN` | 예 | `<주소>:<포트>` |
| `APPROVAL_STORE` | 예 | `sqlite`, `postgres` |
| `APPROVAL_SQLITE_PATH` | `sqlite`일 때 | 파일 경로 |
| `APPROVAL_DATABASE_URL_FILE`, `APPROVAL_DATABASE_URL_ENV` | `postgres`일 때 하나 | 비밀값. 접속 문자열 |
| `APPROVAL_KEY_ID` | 예 | 서명 키 이름 |
| `APPROVAL_SEED_FILE`, `APPROVAL_SEED_ENV` | 하나 | 비밀값. 서명 시드 |
| `APPROVAL_MAX_TTL_SECS` | 예 | 1~86400. `guard.toml`의 `max_ttl_secs` 이하 |
| `APPROVAL_ACTIONS_FILE` | 예 | 아래 「설정 파일」 |
| `APPROVAL_RULES_FILE` | 예 | 아래 「설정 파일」 |
| `APPROVAL_USERS_FILE` | 예 | 아래 「설정 파일」 |
| `APPROVAL_OWNERS_FILE` | 이슈 액션이 있을 때 | 아래 「설정 파일」 |
| `APPROVAL_SLACK_APP_ID` | 예 | 승인 앱의 `api_app_id` |
| `APPROVAL_CALLER_KEYS_FILE`, `APPROVAL_CALLER_KEYS_ENV` | 하나 | 비밀값. `{"ontology":["<16진 64자>"],"runtime":["..."]}` |
| `APPROVAL_PROPOSAL_API_URL` | 예 | `https://...` |
| `APPROVAL_PROPOSAL_API_KEY_FILE`, `APPROVAL_PROPOSAL_API_KEY_ENV` | 하나 | 비밀값. 16진 64자 |
| `APPROVAL_PROPOSAL_API_CA_FILE` | 아니오 | PEM. 사내 CA |
| `APPROVAL_OUTBOX_DIR` | 예 | 승인 문서 폴더 |
| `APPROVAL_OTLP_TRACES_URL` | 예 | `otelrecord.NewProvider`의 `EndpointURL` |

- `_ENV`는 값을 담은 다른 환경 변수의 이름. 그 이름은 `APPROVAL_`로 시작하지 않음
- 비밀값 파일은 소유자만 읽는 일반 파일(권한의 `0077` 비트가 0). 시드는 `signature.SeedFromFile`, `signature.SeedFromEnv`를 그대로 씀
- 표에 없는 `APPROVAL_` 키가 있으면 시작 실패. 오타로 설정이 빠지는 일을 잡음
- 접속 문자열은 `sslmode=verify-full`만 받음. 호스트가 루프백이거나 유닉스 소켓이면 예외. `pgxpool.ParseConfig` 결과에서 본 접속과 모든 대체 접속의 `TLSConfig`가 있고 `InsecureSkipVerify`가 거짓인지로 판단. `sslmode`를 비우면 평문 대체 접속이 생기므로 거부됨
- 기록기는 늘 붙음. `traceparent` 없는 제안은 접수되지 않음

설정 파일. 모두 `encoding/json/v2`로 읽고 모르는 필드와 중복 키를 거부함.

| 파일 | 모양 | 검사 |
|---|---|---|
| 액션 | 공유 벡터의 `defs`와 같은 배열: `[{"action","version","description","risk","revert_kind","revert_action","params":[{"name","type"}]}]` | `signature.NewActionDefs`. 비어 있으면 거부 |
| 규칙 | `{"create_issue":{"min_approvals":1,"approvers":["person:alice"]}}` | 액션 파일과 액션 이름 집합이 같음. `min_approvals` 1~16, `risk: high`면 2 이상. 승인자는 `person:`으로 시작하고 서로 다르며 `min_approvals`명 이상 |
| 사용자 | `{"T0001/U0001":"person:alice"}` | 값은 `person:<id>` |
| 소유 팀(#30) | `{"jira_project_owners":{"PROJ":"team:devex"},"repo_owned_by":{"bot-loop/bot-guard":"team:devex"},"team_members":{"team:devex":["person:alice"]}}` | 키 형식, 팀은 `team:<slug>`, 소유 팀마다 구성원 한 명 이상. 이슈 액션이 있는데 파일이 없으면 시작하지 않음 |

- 규칙, 사용자, 소유 팀 파일의 `person:<id>`는 접두사까지 128바이트 이하이고 제어 문자와 쉼표가 없어야 함. 승인 문서의 승인자 규칙과 같은 함수(`signature.CheckApproverName`)로 봄
- 액션 파일은 `bot-guard`가 고정한 정의와 값이 같아야 함. 다르면 실행기가 `card_mismatch`로 거부함. 온톨로지 정의 파일에서 직접 읽는 일은 #13
- `ActionDetail.Params`는 정의의 파라미터 순서로 다시 놓음. JSON 객체의 순서를 원본이 지키지 않아도 문서의 키 순서가 정의와 같음. 정의에 없는 이름은 뒤에 붙여 `ErrCard`가 나게 둠

### 시작, 종료, 로그

- 시작 순서: 설정 → 설정 파일 → 비밀값 → 서명자 → 저장소 → 승인 문서 폴더 → 기록기 → 포트 열기
- 종료 코드: 0 정상 종료, 2 설정 오류, 1 그 밖의 실패
- `SIGTERM`, `SIGINT`: 새 연결을 막고 처리 중인 요청을 15초까지 기다린 뒤 span을 내보내고 저장소를 닫음
- HTTP 제한: `ReadHeaderTimeout` 5초, `ReadTimeout` 10초, `WriteTimeout` 15초, `IdleTimeout` 60초
- 로그는 표준 오류에 JSON 한 줄씩(`log/slog`). 포트를 열면 `addr` 필드에 실제 주소
- 요청 로그 필드: `path`, `caller`, `proposal_id`, `approver`, `outcome`, `code`, `approvals`, `required`, `duration_ms`. 판단하지 못한 오류는 `err`에 문구
- 본문, `reason`, 인자, 키, 시드, 접속 문자열은 로그에 넣지 않음
- 판 번호는 `-ldflags "-X main.version=<값>"`. 비우면 `dev`

### 이미지와 OCI 차트의 범위

- 이미지와 차트는 이 저장소가 냄. `bot-deploy` ADR-0006이 서비스 저장소의 몫으로 정함
- #21에는 넣지 않고 새 이슈 하나로 나눔. 레지스트리 쓰기 권한과 배포 태그 규칙이 필요하고, 이미지·차트·마이그레이션이 한 묶음이어야 `bot-deploy`가 버전을 고정할 수 있음. 이 문서를 쓰는 작업에서는 이슈를 만들지 않음

| 항목 | 새 이슈가 따를 값 |
|---|---|
| 이미지 | `ghcr.io/bot-loop/bot-approval`. `CGO_ENABLED=0` 정적 실행 파일, 루트가 아닌 사용자, 읽기 전용 루트 파일 시스템 |
| 이미지에 담는 것 | `approval-gate`, `approval-pubkey`, `migrations/` |
| 차트 | `oci://ghcr.io/bot-loop/charts/bot-approval` |
| 차트에 담는 것 | Deployment, Service, NetworkPolicy(관문과 온톨로지만 접속), 승인 문서 볼륨. 마이그레이션 Job은 `bot-deploy#23` 방식 |
| 비밀값 | Secret을 환경 변수로 주입하고 `_ENV` 키를 씀 |

- 쿠버네티스에서 `_FILE`을 쓰지 않는 이유: `fsGroup`이 있으면 kubelet이 읽기 전용 볼륨 파일에 그룹 읽기(`0440`)를 더해 소유자 전용 검사에 걸림

### 파일별 변경

| 파일 | 변경 |
|---|---|
| `cmd/approval-gate/main.go`(신규) | 신호 처리, 설정 읽기, 조립, 종료 코드 |
| `cmd/approval-gate/main_test.go`(신규) | 실행 파일을 빌드해 띄우는 전체 시험 |
| `cmd/approval-gate/postgres_test.go`(신규, `integration`) | 같은 흐름을 Postgres로 |
| `internal/service/config.go`, `config_test.go`(신규) | 환경 변수, 비밀값, 접속 문자열 검사 |
| `internal/service/files.go`, `files_test.go`(신규) | 설정 파일 셋, `fileRoles`, 인자 순서 |
| `internal/service/service.go`, `service_test.go`(신규) | HTTP 처리, 응답 코드 |
| `internal/service/outbox.go`, `outbox_test.go`(신규) | `Delivery`, `dirDelivery` |
| `internal/service/testdata/interaction.json`(신규) | Slack 문서의 예를 따른 `block_actions` payload. 값은 가짜 |
| `internal/proposalapi/client.go`, `client_test.go`(신규) | 제안 API 클라이언트 |
| `reqauth/reqauth.go`, `reqauth_test.go`(신규) | 요청 서명과 확인 |
| `approval/roles.go`, `approval/roles_test.go`(신규) | `RoleChecker` |
| `approval/approval.go` | `Handler.Roles`, 승인과 거절의 권한 판단을 한 함수로 |
| `approval/event.go`, `approval/event_test.go` | `RefusalCode`, 거부 목록에 `ErrRoleUnavailable` |
| `botrecord/botrecord.go`, `botrecord/botrecord_test.go` | 코드 표 대신 `approval.RefusalCode` |
| `slackcb/payload.go`, `slackcb/payload_test.go` | `ParseInteraction(payload []byte) (Click, error)` 분리, `Click.AppID` 추가. `ParseBlockAction`은 form을 벗겨 이 함수를 부름 |
| `internal/pgtest/pgtest.go`(신규, `integration`) | `pgstore_test.go`의 컨테이너 기동과 새 DB 도우미 |
| `approval/pgstore/pgstore_test.go` | 위 도우미 사용. 시험 내용은 그대로 |
| `docs/gate-api.md`(신규) | 부르는 쪽이 볼 HTTP 인터페이스, 서명 규칙과 고정값, 응답 코드 |
| `README.md` | 실행 방법, 설정 표, 「아직 없는 것」, 거부 코드 `role_unavailable` |

- 의존성 추가 없음
- `payload_test.go`는 `Click`을 필드 이름 없이 만들어 필드를 더하면 컴파일이 깨짐. 이름을 적어 고침

### 안전장치별 테스트

안전장치를 빼면 적힌 테스트가 실패해야 함.

| 안전장치 | 빼는 방법 | 실패해야 하는 테스트 |
|---|---|---|
| 서명 없는 요청 거부 | `reqauth.Verify` 호출 삭제 | `TestServer_RejectsUnsigned` |
| 본문·경로·메서드·시각·호출자 변조 거부 | 서명 대상에서 항목 하나를 뺌 | `TestVerify_RejectsTampering/<항목>`, `TestSign_Golden` |
| 오래된 요청 거부 | 시각 검사 삭제 | `TestVerify_RejectsStale` |
| 호출자별 경로 제한 | 호출자 비교 삭제 | `TestServer_CallerCannotUseOtherPath` |
| 다른 Slack 앱의 버튼 거부 | `api_app_id` 비교 삭제 | `TestInteractions_RejectsOtherApp` |
| 모르는 사용자 거부 | 사용자 조회 실패를 Slack ID로 대신함 | `TestInteractions_RejectsUnknownUser` |
| 자기 승인 금지 | `on_behalf_of`를 버리고 `requested_by`만 씀 | `TestProposal_RequesterRules`, `TestBinary_ProposeApproveSign` |
| 역할 확인 실패 때 거부 | `ErrRoleUnavailable` 대신 통과 | `TestApprove_RoleCheckerDownRefuses`, `TestReject_RoleCheckerDownRefuses` |
| 소유 팀을 모르는 이슈의 승인 거부(#30) | `lookup`의 거부 분기 삭제 | `TestInteractions_IssueOwner`, `TestOwnerRoles_CloseIssue` |
| `close_issue`의 소유 팀을 온톨로지에서 읽음(#35) | `cmd/approval-gate/main.go`의 `Issues` 연결 삭제 | `TestBinary_CloseIssue` |
| 낡은 이슈로 소유 팀을 정하지 않음(#35) | `stale` 검사 삭제 | `TestIssue_Refuses`, `TestBinary_CloseIssue` |
| 접수 때 고정한 카드로만 승인 | 다시 접수할 때 카드 해시를 비교하지 않음 | `TestProposals_RepeatWithChangedCard` |
| 연결이 끊겨도 서명과 전달을 마침 | `WithoutCancel` 삭제 | `TestInteractions_FinishesAfterClientLeaves` |
| 기록 오류 때도 발급한 문서 전달 | 오류가 있으면 전달하지 않음 | `TestInteractions_DeliversWhenFinishFails` |
| 승인 문서가 반만 쓰인 채 보이지 않음 | 임시 파일 없이 최종 이름에 씀 | `TestDirDelivery_WriteFailureLeavesNoDocument` |
| 원본 API 평문 접속 거부 | 주소 검사 삭제 | `TestNew_RejectsPlainHTTP` |
| 원본 API 리다이렉트 거부 | `CheckRedirect` 삭제 | `TestProposal_DoesNotFollowRedirect` |
| 경로 조작 ID 거부 | ID 형식 검사 삭제 | `TestProposals_RejectsBadID` |
| 검증 없는 DB 접속 거부 | 접속 문자열 검사 삭제 | `TestConfig_RejectsUnverifiedDatabaseTLS` |
| 위험도별 승인 수 하한 | `risk` 비교 삭제 | `TestRules_HighRiskNeedsTwo` |
| 권한이 넓은 비밀값 파일 거부 | 권한 검사 삭제 | `TestConfig_RejectsReadableSecretFile` |
| 비밀값을 로그와 오류에 남기지 않음 | 오류에 읽은 값을 넣음 | `TestConfig_ErrorsHideSecrets`, `TestBinary_LogsHideSecretsAndContent` |
| 설정 오타 거부 | 모르는 키 검사 삭제 | `TestConfig_RejectsUnknownKey` |

테스트 내용:

- `TestBinary_ProposeApproveSign`: `go build -race`로 만든 실행 파일을 SQLite로 띄움. 가짜 원본은 `httptest.NewTLSServer`이고 인증서를 `APPROVAL_PROPOSAL_API_CA_FILE`로 줌
  1. 제안 접수 201, 같은 요청 200과 바이트까지 같은 본문
  2. 요청한 사람의 클릭은 `self_approval`, 첫 승인자는 `recorded`, 같은 사람의 두 번째 클릭은 `duplicate_click`
  3. `SIGTERM`으로 끝내고(종료 코드 0) 같은 DB로 다시 띄움
  4. 원본의 `reason`을 바꾸면 409 `proposal_changed`, 되돌리고 둘째 승인자가 누르면 `signed`
  5. 폴더의 파일 하나를 `signature.Verifier`로 검증. 승인자 둘, 정의 순서의 `params`
  6. 다시 누르면 `already_executed`이고 파일은 그대로 하나
- `TestBinary_LogsHideSecretsAndContent`: 같은 흐름의 표준 오류와 DB 파일에서 시드, 키 셋, `reason`의 표시 문자열이 0건
- `TestInteractions_FinishesAfterClientLeaves`: 역할 확인에서 멈춘 동안 클라이언트가 연결을 끊고, 멈춤을 푼 뒤 문서가 전달되는지 확인
- `TestDirDelivery_WriteFailureLeavesNoDocument`: `dirDelivery`의 비공개 필드 `create func(dir string) (tempFile, error)`에 절반만 쓰고 오류를 내는 파일을 넣음. `*.json`이 0개
- `TestReplay_ChangesNothing`: 서명한 접수 요청과 클릭 요청을 같은 바이트로 다시 보내면 승인 수와 문서 수가 그대로
- `TestPostgres_ProposeApproveSign`(`integration`): 실행 파일 두 개를 같은 DB에 붙이고 마지막 승인 클릭 둘을 동시에 보냄. `signed` 하나, 문서 하나
- `TestRefusalCode_KeepsRecordValues`: 옮기기 전 코드 여덟 개의 값이 같음
- 클릭 요청은 `testdata/interaction.json`의 고정 값에서 사용자, 결정, 버튼 값만 바꿔 만듦. Slack 계정을 쓰지 않음

### 이슈 완료 조건과 대응

| 조건 | 테스트 |
|---|---|
| 실행 파일을 띄워 제안, 승인, 서명 문서 발급까지 한 번에 확인 | `TestBinary_ProposeApproveSign`, `TestPostgres_ProposeApproveSign` |

### 검증 명령

```sh
test -z "$(gofmt -l .)" && go vet -tags integration ./... && golangci-lint run --build-tags=integration
go test -race ./...
go test -race -tags integration ./...
CGO_ENABLED=0 go build -trimpath -o "$(mktemp -d)/approval-gate" ./cmd/approval-gate
git diff --exit-code origin/main -- signature
```

- 기대 결과: 모두 종료 코드 0, 건너뛴 테스트 없음

### 남는 것

- 요청 서명 방식과 접수 형식을 `bot-runtime`, `ontology`와 합의. 여기 적은 것은 이 저장소의 제안
- `ontology#31`의 제안 API와 접수 호출. 시험은 가짜 서버로 함
- 접수 응답의 `message`를 게시기에 넘기는 경로. `ontology`가 넘길지 게시기가 직접 받을지 정해지지 않음
- `bot-guard`가 승인 문서 폴더를 읽는 명령
- 이미지와 차트를 만드는 이슈
- 운영에서 켜는 조건: #13(서명 직전 검증 규칙)과 #14(역할 확인)가 먼저. 그 전에는 규칙 파일의 고정 명단이 승인자를 정하고 역할 회수가 재시작 전까지 반영되지 않음
- 합의가 남으므로 구현 PR은 `Refs #21`로 엶

## 확인한 것

버리는 사본(Go 1.27.4, macOS arm64, Postgres 18 컨테이너)에서 확인함. 사본은 커밋하지 않음.

- 두 저장소가 `storetest.Run`의 지금 단언을 `Join`을 거쳐 통과
- 커밋 거부와 응답 유실에서 `Run` 0회. `inTx`가 커밋 오류를 버리게 고치면 두 시험 모두 실패
- 0003만 적용한 DB에서 접수와 승인이 되고, 0004 뒤 옛 행의 클릭은 `ErrProposalChanged`
- 열로 좁힌 `UPDATE` 권한으로 접수, 승인, 결과 기록이 되고 `required`, `expires_at`, `content_sha256`의 `UPDATE`와 `DELETE`는 권한 오류
- SQLite 판 2 파일을 판 3으로 올리면 승인자 기록이 남고, 작은 파일 하나에서 옛 `reason` 글자가 파일에 남지 않음
- 실행 파일로 접수, 자기 승인 거부, 재시작, 내용 변경 거부, 서명, `Verifier` 검증까지 통과. 마지막 클릭의 원본 읽기는 3번
- 내용 해시는 `shasum`, 요청 서명은 `openssl`로 다시 계산해 같은 값
- pgx 5.13.0에서 `sslmode`를 비우거나 `prefer`면 평문 대체 접속이 생기고, `require`와 `verify-ca`는 `InsecureSkipVerify`가 참. 형식이 틀린 접속 문자열의 오류는 비밀번호를 `xxxxx`로 가림

## 확인 못 한 것

- 실제 Slack이 Socket Mode로 보내는 버튼 payload의 크기와 모양. 문서의 예로만 확인
- 관문을 거친 전체 응답 시간이 Slack의 3초 안에 드는지
- 쿠버네티스에서 Secret 볼륨의 파일 권한. 소스 코드로만 확인
- PgBouncer transaction 모드에서 `pgstore`의 동작. `bot-deploy#25`에서 확인
- 네트워크 파일 시스템에서 `rename`과 폴더 `fsync`의 보장 [미확인]. 승인 문서 폴더는 로컬 디스크에 둠
- `TestInteractions_FinishesAfterClientLeaves`처럼 표에만 있고 사본에서 만들지 않은 시험의 안정성

## 다른 문서와 어긋난 곳

- `slackcb.NewHandler`의 본문 상한은 64KiB. 카드 글이 최대 40000바이트이고 form 인코딩에서 한글이 세 배로 늘어, 큰 카드의 버튼이 413이 될 수 있음. 이 서비스는 그 입구를 쓰지 않아 여기서 고치지 않음
- `ontology` ADR-0003은 검증 규칙이 서명 직전에도 돈다고 적음. #13 전에는 그 단계가 없음
- `bot-runtime` README는 승인 결과를 워크플로 신호로 받는다고 적음. 보내는 쪽 계약이 없어 여기서 다루지 않음

## 참고한 원문

- Socket Mode의 메시지 모양과 검증: https://docs.slack.dev/apis/events-api/using-socket-mode
- `block_actions` payload의 `message`: https://docs.slack.dev/reference/interaction-payloads/block_actions-payload
- 버튼 응답 3초: https://docs.slack.dev/interactivity/handling-user-interaction
- Postgres `DROP COLUMN`과 표 다시 쓰기: https://www.postgresql.org/docs/18/sql-altertable.html
- `FOR UPDATE`에 필요한 권한: https://www.postgresql.org/docs/18/sql-select.html
- SQLite `DROP COLUMN`: https://www.sqlite.org/lang_altertable.html
- `fsGroup`의 파일 권한 변경: https://github.com/kubernetes/kubernetes/blob/v1.36.0/pkg/volume/volume_linux.go
- `encoding/json/v2`: https://pkg.go.dev/encoding/json/v2
