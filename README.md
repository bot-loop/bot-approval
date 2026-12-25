# bot-approval

봇의 변경 제안을 사람이 버튼으로 승인했는지 확인하고 승인 문서에 서명하는 게이트다.

- 봇은 쓰기 열쇠를 갖지 않는다
- 실행 열쇠는 `bot-guard` 실행기로 옮긴다
- 실행기는 이 저장소의 서명을 검증한 승인만 실행한다
- 다른 봇 저장소보다 작게 유지하고 리뷰를 더 엄하게 한다

## 역할 변화

| 일 | 지금 | `bot-guard` 이후 |
|---|---|---|
| 승인 규칙(승인자, 자기 승인 금지, N인, 만료, SHA 묶기) | 이 저장소 | 이 저장소 |
| 승인 문서 서명(ed25519) | 없음 | 이 저장소 |
| 쓰기 열쇠 보관과 실행, readback | 이 저장소 핸들러 | `bot-guard` 실행기 |

- 기존 핸들러(`ipblock` 등)는 `bot-guard`에 같은 동작이 생기면 옮기거나 지운다(`bot-loop/bot-guard#20`)
- 기록 형식과 제안 형식(`{action, target, reason}`)은 `bot-record` 저장소를 따른다

## 게이트가 지키는 것

- 승인자 재확인: 카드를 만든 시점이 아니라 누른 시점에 허용 목록을 다시 본다.
- 자기 승인 금지: 제안을 요청한 사람은 승인할 수 없다.
- 커밋 SHA 묶기: 승인은 제안이 만들어진 커밋에만 유효하다.
- 만료: 기한이 지난 제안은 승인할 수 없다.
- N인 승인: 서로 다른 승인자가 정해진 수만큼 눌러야 한다(차단은 2인).
- 1회 실행: 같은 제안은 한 번만 실행한다. 실패해도 다시 실행하지 않고 새 제안을 만든다.
- 인자 재검증: 실행 직전에 핸들러의 검사기가 대상 값을 다시 본다.

## 아직 없는 것

- Slack Events API(`event_id`), 카드 전송, 결과 알림(`Worker.Report` 훅만 있음)
- 온톨로지의 제안 API, 이슈 조회 API와 접수 호출. `approval-gate`의 읽기 쪽만 있고 형식은 [docs/gate-api.md](docs/gate-api.md)의 제안
- 승인 문서 폴더를 읽어 실행하는 `bot-guard` 명령
- 컨테이너 이미지와 OCI 차트
- 액션 정의를 온톨로지에서 읽기, 서명 직전 검증 규칙, 클릭 시점의 온톨로지 권한 확인. 지금은 규칙 파일의 고정 명단이 승인자를 정하고 역할 회수는 재시작해야 반영됨
- 이슈 밖의 `role_scope: target_owner` 액션(`open_pr`, `mute_alert`, 배포 등)의 소유 팀 확인(#13). 규칙 파일의 명단만 본다
- 실제 차단 장치 연동, 만료 지난 항목 청소와 해제, 배포 승인·이슈 생성 실행: `bot-guard` 실행기 담당

## 저장소

게이트는 `approval.Store`를 쓴다.

- DB에는 승인 상태와 1회 실행 표시만 둔다. 제안 내용(`action`, `target`, `reason`, 요청자, `bound_sha`, `trace_parent`)의 원본은 온톨로지 제안 기록이다
- 구현: 메모리(`approval.NewMemStore`, 제안을 통째로 담고 단위 시험에만 씀), 상태 저장소(`approval.StateStore`)인 SQLite(`approval/sqlitestore`)와 Postgres(`approval/pgstore`)
- 상태 저장소는 `approval.NewJoinedStore`로 제안 원본(`approval.ProposalSource`)과 묶어 게이트에 넣는다. 원본을 읽는 HTTP 구현은 `approval-gate`가 쓴다(`internal/proposalapi`)
- 상태에 담는 값: 제안 ID, 필요한 승인 수, 기한, 카드 해시, 내용 해시, 승인자, 거절, 선점, 실행 결과. 승인 수·기한·카드 해시는 접수 때 값을 쓴다
- 원본 내용의 해시가 접수 때와 다르면 `ErrProposalChanged`, 원본을 읽지 못하면 `ErrProposalUnavailable`이다. 둘 다 승인 상태를 바꾸지 않는다
- SQLite와 Postgres는 재시작 뒤에도 선점한 제안을 다시 실행하지 않는다
- SQLite 판 1·2 파일은 `Open`이 판 3으로 올리며 제안 내용 열을 지운다. 내용 해시가 생기기 전 제안은 승인되지 않는다

```go
states, err := sqlitestore.Open("/var/lib/bot-approval/approval.db")
if err != nil {
	return err
}
store, err := approval.NewJoinedStore(states, source) // source는 approval.ProposalSource
if err != nil {
	return err
}
gate := approval.New(store, nil)
```

Postgres는 여러 프로세스가 같은 상태를 쓸 때 고른다.

- 표는 `migrations/`의 SQL을 마이그레이션 역할로 번호순으로 먼저 적용한다. 서비스는 DDL을 실행하지 않고, 표나 열(`0002_approval_card.sql`, `0003_approval_content_hash.sql`)이 없으면 `Open`이 실패한다
- `0003_approval_content_hash.sql`은 내용 해시 열을 더하고, `0004_drop_proposal_content.sql`은 제안 내용 열을 지운다
- 열이나 표를 지우는 파일은 첫 SQL 앞에 `-- bot-migrate: contract after=<번호>`를 적는다. 없으면 배포 도구 `bot-migrate`가 적용을 거부한다([마이그레이션 계약](https://github.com/bot-loop/bot-deploy/blob/main/docs/design/tasks/dp-migrate.md))
- 서비스 역할에 필요한 권한

| 표 | 권한 |
|---|---|
| `approval_proposals` | `SELECT`, `INSERT`, `UPDATE (rejected_by, rejected_at, claimed_at, finished_at, run_err)` |
| `approval_approvers` | `SELECT`, `INSERT` |

- 같은 제안의 승인·거절은 제안 행 잠금(`FOR UPDATE`, read committed 고정)으로 줄 세운다
- 커밋이 오류로 끝나면 선점이 남았는지 알 수 없어 실행하지 않는다

```go
states, err := pgstore.Open(ctx, dsn) // dsn은 설정으로 받는다
if err != nil {
	return err
}
defer states.Close()
store, err := approval.NewJoinedStore(states, source)
if err != nil {
	return err
}
gate := approval.New(store, nil)
```

## approval-gate 실행

`cmd/approval-gate`가 게이트, 저장소, 카드, 서명을 조립해 띄운다. 제안 접수와 버튼 전달을 HTTP로 받고, 승인 수가 찬 제안의 승인 문서를 폴더에 쓴다. HTTP 인터페이스와 요청 서명은 [docs/gate-api.md](docs/gate-api.md).

```sh
go build -ldflags "-X main.version=v0.1.0" ./cmd/approval-gate
APPROVAL_LISTEN=127.0.0.1:20080 APPROVAL_STORE=sqlite ... ./approval-gate
```

설정은 환경 변수로 받는다. 빈 값은 없는 것으로 보고, 표에 없는 `APPROVAL_` 키가 있으면 시작하지 않는다.

| 키 | 필수 | 형식 |
|---|---|---|
| `APPROVAL_LISTEN` | 예 | `<주소>:<포트>` |
| `APPROVAL_STORE` | 예 | `sqlite`(로컬), `postgres`(운영) |
| `APPROVAL_SQLITE_PATH` | `sqlite`일 때 | 파일 경로 |
| `APPROVAL_DATABASE_URL_FILE`, `_ENV` | `postgres`일 때 하나 | 비밀값. 접속 문자열. `sslmode=verify-full`(루프백·유닉스 소켓은 예외) |
| `APPROVAL_KEY_ID` | 예 | 서명 키 이름 |
| `APPROVAL_SEED_FILE`, `_ENV` | 하나 | 비밀값. 서명 시드 |
| `APPROVAL_MAX_TTL_SECS` | 예 | 1~86400. `guard.toml`의 `max_ttl_secs` 이하 |
| `APPROVAL_ACTIONS_FILE` | 예 | 액션 정의 |
| `APPROVAL_RULES_FILE` | 예 | 승인 규칙 |
| `APPROVAL_USERS_FILE` | 예 | Slack 사용자와 사람 ID |
| `APPROVAL_OWNERS_FILE` | 액션에 `create_issue`나 `close_issue`가 있을 때 | 이슈 대상의 소유 팀 |
| `APPROVAL_SLACK_APP_ID` | 예 | 승인 앱의 `api_app_id` |
| `APPROVAL_CALLER_KEYS_FILE`, `_ENV` | 하나 | 비밀값. `{"ontology":["<16진 64자>"],"runtime":["<16진 64자>"]}` |
| `APPROVAL_PROPOSAL_API_URL` | 예 | 온톨로지 API 주소. 제안과 `close_issue`의 이슈를 여기서 읽음. `https://...`(루프백만 `http`) |
| `APPROVAL_PROPOSAL_API_KEY_FILE`, `_ENV` | 하나 | 비밀값. 16진 64자 |
| `APPROVAL_PROPOSAL_API_CA_FILE` | 아니오 | PEM. 사내 CA |
| `APPROVAL_OUTBOX_DIR` | 예 | 있는 폴더. 다른 사용자(other) 권한 없음 |
| `APPROVAL_OTLP_TRACES_URL` | 예 | traces 경로까지 적은 주소 |

- `_ENV`는 값을 담은 다른 환경 변수의 이름이고 `APPROVAL_`로 시작하지 않는다
- `_FILE`은 소유자만 읽는 일반 파일(0600)이어야 한다
- 종료 코드: 0 정상 종료(`SIGTERM`, `SIGINT`), 2 설정 오류, 1 그 밖의 실패
- 로그는 표준 오류에 JSON 한 줄씩. 본문, `reason`, 인자, 비밀값은 남기지 않는다

설정 파일은 JSON이고 모르는 필드와 중복 키를 거부한다.

| 파일 | 예 | 검사 |
|---|---|---|
| 액션 | `[{"action":"create_issue","version":"0123456789abcdef","description":"이슈를 만든다","risk":"medium","revert_kind":"action","revert_action":"close_issue","params":[{"name":"title","type":"string"}]}]` | `signature.NewActionDefs`. `bot-guard`가 고정한 정의와 값이 같아야 함 |
| 규칙 | `{"create_issue":{"min_approvals":1,"approvers":["person:alice"]}}` | 액션 이름 집합이 액션 파일과 같음. `min_approvals` 1~16, `risk: high`면 2 이상 |
| 사용자 | `{"T0001/U0001":"person:alice"}` | 값은 `person:<id>` |
| 소유 팀 | `{"jira_project_owners":{"PROJ":"team:devex"},"repo_owned_by":{"bot-loop/bot-guard":"team:devex"},"team_members":{"team:devex":["person:alice"]}}` | 저장소는 `<소유자>/<저장소>`, Jira는 프로젝트 키, 팀은 `team:<slug>`. 소유 팀마다 `team_members`에 한 명 이상 |

규칙, 사용자, 소유 팀 파일의 `person:<id>`는 접두사까지 128바이트 이하이고 제어 문자와 쉼표가 없어야 한다. 승인 문서의 승인자 규칙([docs/approval-v2.md](docs/approval-v2.md))과 같고, 어긋나면 시작하지 않는다.

이슈 액션(`create_issue`, `close_issue`)은 규칙 파일의 `approvers`이면서 대상의 소유 팀 구성원인 사람만 승인하거나 거절한다.

- 소유 팀을 찾는 순서는 `bot-loop/ontology`의 `docs/design/domain-ontology.md` 「Issue의 소유 팀」을 따른다. `jira_project_owners`는 그 문서의 `config.jira_project_owners`다
- 어느 단계든 값이 없으면 `owner_unknown`으로 거부한다. 저장소 이름은 대소문자까지 같아야 한다
- `close_issue`는 클릭할 때마다 온톨로지에서 `Issue` 객체를 읽어 소유 팀을 찾는다(`internal/proposalapi`). 주소, 키, CA는 제안 API와 같은 설정을 쓰고 형식은 [docs/gate-api.md](docs/gate-api.md) 「이슈 조회 API 응답 형식」이다
- 온톨로지에 없는 이슈는 `owner_unknown`으로 거부한다. 응답이 없거나 형식이 틀리거나 신선도 목표를 넘긴(`stale`) 이슈는 `role_unavailable`이고 다시 누를 수 있다
- `repo_owned_by`와 `team_members`는 온톨로지 권한 API(#14)가 생기기 전까지 쓰는 사본이다. CODEOWNERS나 팀이 바뀌면 파일을 고치고 재시작한다

## IP 차단

`ipblock.New`가 `block_ip` 핸들러를 만든다.

- 2인 승인이 필요하다
- 사설·예약·너무 넓은 대역과 허용 목록 대역은 실행 직전에 거절한다
- 차단 항목에는 만료를 반드시 넣는다
- 만료 상한은 24시간이다. `bot-loop/ontology`의 `actions/block_ip.yaml`에 있는 `ttl` 상한(86400초)과 같다. `MaxTTL`로 더 낮출 수 있고 24시간을 넘기면 `ipblock.New`가 실패한다
- `TestMaxTTL_MatchesDefinition`이 상한과 정의 사본(`ipblock/testdata/block_ip.yaml`)의 `ttl` 상한을 대조한다. CI는 `bot-loop/ontology` main의 정의로도 대조하고 값이 다르거나 정의를 받지 못하면 실패한다
- 사본은 `bot-loop/ontology` 커밋 `bad483ed693ee09c0846a1deaf65b0d1320f8bd9`의 파일이다. 상한이 바뀌면 `maxTTL`, 사본, 이 커밋을 함께 바꾼다
- `ipblock.Run`을 직접 불러도 TTL이 0 이하이거나 24시간을 넘으면 목록에 넣지 않고 오류를 돌려준다
- 넣은 뒤 `Blocklist.List`로 다시 읽어 확인한다(readback)
- 같은 대역에 만료가 요청보다 늦은 항목이 있으면 확인 실패다. 다른 승인으로 들어간 차단일 수 있어 기존 항목의 만료는 줄이지 않는다
- 확인에 실패하면 `ErrReadbackMismatch`로 실패 처리하고 게이트는 성공으로 기록하지 않는다
- 실제 장치는 `ipblock.Blocklist` 구현으로 붙인다
- 파일 구현(`ipblock.FileBlocklist`)은 테스트와 로컬용이다

```go
h, err := ipblock.New(ipblock.Config{
	List: &ipblock.FileBlocklist{Path: "blocklist.json"}, TTL: 24 * time.Hour,
	Approvers: isLead,
})
gate.Register("block_ip", h)
```

## Slack 버튼 콜백

`slackcb.NewHandler`가 Slack 버튼(block_actions) 콜백을 받는다.

- 콜백은 신뢰하지 않는 입력이라 아래 순서로 거른다
- 핸들러는 게이트를 호출하지 않는다. 3초 안에 200을 응답하고 `Job`을 큐에 넣는다
- 작업자(`slackcb.Worker`)가 큐에서 꺼내 `Gate.ApproveCard`·`Gate.Reject`를 호출한다

1. 서명 검증: `X-Slack-Signature`(HMAC-SHA256, `v0:<시각>:<원본 본문>`)를 상수 시간으로 비교. `X-Slack-Request-Timestamp`가 5분 넘게 어긋나면 거부. 응답은 401, 본문 없이 상태 코드만
2. 형식 검사: 본문 64KiB 제한, 버튼 하나. 규약 밖 `action_id`·값 길이는 400으로 거부
3. 사용자 확인: `Config.Users`가 Slack 사용자를 게이트의 사람 ID로 변환. 모르는 사용자는 403. 제안의 `RequestedBy`와 같은 ID 체계여야 자기 승인 금지가 동작한다
4. 중복 제거: `api_app_id/팀/사용자/action_id/action_ts`를 키로 한 번만 큐에 넣는다. 큐가 가득 차면 키를 지우고 503을 응답해 Slack 재시도가 다시 처리되게 한다

버튼 규약:

- `action_id`: `approval.approve` 또는 `approval.reject`
- `value`: `<카드 해시 64자>:<제안 ID 1~128바이트>`. 해시가 없는 옛 형식은 400
- 카드 전송은 아직 없다

## 승인 카드

`card.New`가 `signature.Card`를 Slack Block Kit 메시지로 만든다. 네트워크를 쓰지 않는다.

- 동작 영역은 액션 정의와 `params`에서 만들고, 봇이 쓴 `reason`은 「신뢰 안 됨」 아래에 줄마다 `│ `를 붙여 둔다
- 모든 글은 `plain_text`이고 보이지 않는 글자는 `\u{16진}`으로 보인다
- Slack 상한(블록 50개, 글 합계 40000바이트)을 넘으면 `card.ErrTooLarge`다. 줄이거나 생략하지 않는다
- 화면 문구나 배치를 바꾸면 `signature.CardTemplate`을 올린다. `TestNew_GoldenTemplate1`이 템플릿 1을 고정한다
- 카드 해시를 제안에 저장하고, 클릭과 서명 직전에 대조한다. 예는 [docs/approval-v2.md](docs/approval-v2.md) 「승인 카드」

`MemDeduper`:

- 프로세스 메모리에만 키를 둔다. 재시작하면 키가 사라진다
- 같은 클릭이 다시 와도 게이트가 `ErrDuplicateClick`·`ErrAlreadyExecuted`로 막는다
- 이 경로에는 변경 실행 권한이 없다. 실행은 게이트의 핸들러만 한다

## 실행 기록

`botrecord.New`가 만든 기록기를 `Gate.WithRecorder`로 달면 사건마다 `bot-record`의 `record.Run`을 OTel span으로 남긴다.

- 모든 span은 제안을 만든 봇 실행의 trace(`Proposal.TraceParent`) 아래에 붙어 승인 한 건의 경과가 trace 하나로 보인다
- 기록기가 있으면 `Propose`가 `TraceParent` 없는 제안을 거부한다. 기록기가 없으면 기존대로 받는다
- 기록 실패는 승인·실행 결과를 바꾸지 않는다. `Config.Errors` 콜백으로만 알린다(nil이면 `New` 오류)
- 기록기 호출은 게이트 잠금 밖에서 한다
- `callog` 호출 기록은 남기지 않는다. 승인 경과는 제안한 봇의 trace에 붙으므로 이 봇은 하루 대사의 봇 단위가 아니다
- `TracerProvider`는 호출자가 만들어 넘긴다(`otelrecord.NewProvider`)

| 사건(`bot.event`) | 언제 | `bot.approval_status` | 그 밖 |
|---|---|---|---|
| `proposed` | `Propose` 성공 | `pending` | `bot.trigger=bot` |
| `approval` | 승인 기록(수 모자람, 실행 직전 포함) | `pending` | `bot.approved_by` |
| `executed` | 선점 뒤 `Check`·`Run` 성공 | `approved` | `bot.approved_by` |
| `signed` | 선점 뒤 승인 문서 서명 성공(`WithIssuer`) | `approved` | `bot.approved_by` |
| `failed` | 선점 뒤 `Check`, `Run` 또는 서명 실패 | `approved` | `bot.execution_status=failure`, `bot.category=run_failed`, `invalid_arguments` 또는 `sign_failed` |
| `rejected` | `Reject` 성공 | `rejected` | |
| `refused` | 게이트 검사 거부 | 만료면 `expired`, 그 밖 `pending` | `bot.category=refused`, `bot.refusal=<코드>` |

- 없는 제안에 대한 클릭은 붙일 trace가 없어 기록하지 않는다
- 거부는 `bot.execution_status=success`다. 게이트가 정해진 대로 거부한 정상 처리이고 거부 수는 `bot.refusal`로 센다
- 거부 코드: `self_approval`, `not_allowed`, `owner_unknown`, `sha_mismatch`, `duplicate_click`, `already_executed`, `rejected`, `card_mismatch`, `role_unavailable`, `other`. 오류 문구에는 SHA 같은 값이 섞이므로 코드만 남긴다
- `approval`과 `executed`·`failed`는 한 번의 클릭에서 이 순서로 두 건이 나온다
- span 이름은 `bot.run bot-approval`이다

```go
rec, err := botrecord.New(botrecord.Config{
	Tracer: tp.Tracer("bot-approval"), Version: version,
	Errors: func(err error) { log.Print(err) },
})
gate := approval.New(store, nil).WithRecorder(rec)
```

## 승인 문서 서명

`signature.Signer`가 승인 수가 찬 제안에 ed25519로 서명한 승인 문서(봉투) v2를 낸다(`bot-loop/bot-approval#12`). `bot-guard`와 같은 형식이고, 필드 규칙·발급·검증·키 교체는 [docs/approval-v2.md](docs/approval-v2.md)에 적는다.

- 봉투: `{"v":2,"key_id":...,"payload":<base64url 무패딩>,"sig":<base64url 무패딩 64바이트>}`, 16384바이트 이하
- 서명 대상: `"bot-loop/approval/v2\0"` + payload 바이트 그대로
- payload 필드 15개: 제안 필드와 승인자·시각·nonce·traceparent에 `action_type_version`, `params`, `attachments`, `card_template`, `card_sha256`
- v1 문서는 발급하지도 받지도 않는다

게이트 연결:

```go
signer, err := signature.New(signature.Config{
	KeyID: "bot-approval-2027-01", Seed: seed, MaxTTL: 24 * time.Hour,
	Action:  actionSource, // 제안에 고정된 액션 유형 버전·파라미터·첨부. nil이면 발급 실패
	Actions: defs,         // signature.NewActionDefs로 만든 액션 유형 정의
})
gate := approval.New(store, nil).WithIssuer(signer)
// 제안 접수 전에 signer.Card(p)의 해시를 p.CardSHA256에 넣는다. 발급기가 있으면 없는 제안을 거부한다
res, err := gate.ApproveCard(ctx, id, approver, currentSHA, cardSHA256) // 승인 수가 찬 클릭에서만 res.Envelope가 채워진다
```

- `WithIssuer`를 달면 승인 수가 찬 제안에서 핸들러 `Run`을 부르지 않고 서명한 문서를 `Result.Envelope`로 돌려준다. 실행은 문서를 검증하는 `bot-guard`가 한다
- 실행 직전 인자 검사(`Check`)는 서명 전에 그대로 한다. 실패하면 서명하지 않는다
- 거절·만료·SHA 불일치·자기 승인·승인 수 부족은 기존 게이트가 먼저 거부한다. `Signer.Issue`도 거절됨·처리됨·만료·승인 수 부족 상태를 따로 거부한다
- 서명은 선점 한 번에 한 번만 나간다. 문서를 잃어도 다시 발급하지 않고 새 제안을 만든다. 서명 실패도 같다(`approval.ErrSignFailed`, 기록기 `bot.category=sign_failed`)
- 서명 성공 사건은 `signed`(`bot.approval_status=approved`)로 기록한다

서명 키:

- 시드(32바이트)는 파일(`signature.SeedFromFile`, 권한 0600이 아니면 거부)이나 환경 변수(`signature.SeedFromEnv`)로 받는다. 형식은 16진 64자 또는 base64url 무패딩 43자
- 키 값은 로그·오류 문구·`%v` 출력에 넣지 않는다. 키 보관 위치는 `bot-loop/bot-guard#9` 결정을 따른다
- 키 생성·저장 코드는 없다

공개 키 배포:

```sh
go run ./cmd/approval-pubkey -key-id bot-approval-2027-01 -seed-file /path/to/seed
```

```toml
[[approval.keys]]
id = "bot-approval-2027-01"
public_key = "<base64url 무패딩 32바이트>"
```

- 출력 조각을 `bot-guard`의 `guard.toml` `[approval]` 아래에 붙인다. `-seed-env <변수 이름>`도 된다
- 키 교체 절차는 [docs/approval-v2.md](docs/approval-v2.md) 「키 교체」
- 프로그램에서는 `Signer.PublicKey()`·`Signer.GuardConfigKey()`

테스트 벡터:

- `signature/testdata/vectors.json`은 `bot-loop/bot-guard` main `dda0bc6439a279ff37c7ed2e307acc9769e2e7ec`의 `testdata/approval/v2/vectors.json` 사본이다. SHA-256 `9558410af91c61d05642110c5f7a0d3eace39fbbb0789360f78632ddba3eaa46`
- 원본이 바뀌면 사본과 위 커밋, SHA-256을 함께 바꾼다
- `TestVectors_ByteForByte`는 같은 payload에서 봉투가 바이트까지 같은지, `TestVectors_VerifyCodes`는 검증 결과 코드가, `TestVectors_CardCanonical`은 카드 정규 표현과 해시가 같은지 본다
- 테스트 키는 RFC 8032 7.1 TEST 1 공개 시험 키다. 실제 키가 아니다

## 검증

```sh
gofmt -l .
go vet -tags integration ./...
golangci-lint run --build-tags=integration
go test -race -tags integration ./...
tests/migrations.sh
curl -fsSL -o /tmp/block_ip.yaml https://raw.githubusercontent.com/bot-loop/ontology/main/actions/block_ip.yaml
BLOCK_IP_DEFINITION=/tmp/block_ip.yaml go test -count=1 ./ipblock
```

- `integration` 태그 테스트는 Docker로 `postgres:18` 컨테이너를 띄우고 끝나면 지운다. Docker가 없으면 실패한다
- `tests/migrations.sh`는 커밋을 고정한 `bot-migrate`로 `migrations/`를 적용해 파일 검사와 확장·축소 순서를 확인한다. `docker`, `go`, `openssl`이 필요하다
