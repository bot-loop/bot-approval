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

- Slack Events API(`event_id`), 카드 생성·전송, 결과 알림(`Worker.Report` 훅만 있음)
- 승인 문서 ed25519 서명 발급과 공개 키 배포(검증은 실행기가 한다)
- 실제 차단 장치 연동, 만료 지난 항목 청소와 해제, 배포 승인·이슈 생성 실행: `bot-guard` 실행기 담당

## 저장소

제안 상태는 `approval.Store`에 둔다.

- 구현: 메모리(`approval.NewMemStore`), SQLite(`approval/sqlitestore`)
- SQLite는 재시작 뒤에도 선점한 제안을 다시 실행하지 않는다

```go
store, err := sqlitestore.Open("/var/lib/bot-approval/approval.db")
gate := approval.New(store, nil)
```

## IP 차단

`ipblock.New`가 `block_ip` 핸들러를 만든다.

- 2인 승인이 필요하다
- 사설·예약·너무 넓은 대역과 허용 목록 대역은 실행 직전에 거절한다
- 차단 항목에는 만료를 반드시 넣는다
- 넣은 뒤 `Blocklist.List`로 다시 읽어 확인한다(readback)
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
- 작업자(`slackcb.Worker`)가 큐에서 꺼내 `Gate.Approve`·`Gate.Reject`를 호출한다

1. 서명 검증: `X-Slack-Signature`(HMAC-SHA256, `v0:<시각>:<원본 본문>`)를 상수 시간으로 비교. `X-Slack-Request-Timestamp`가 5분 넘게 어긋나면 거부. 응답은 401, 본문 없이 상태 코드만
2. 형식 검사: 본문 64KiB 제한, 버튼 하나. 규약 밖 `action_id`·값 길이는 400으로 거부
3. 사용자 확인: `Config.Users`가 Slack 사용자를 게이트의 사람 ID로 변환. 모르는 사용자는 403. 제안의 `RequestedBy`와 같은 ID 체계여야 자기 승인 금지가 동작한다
4. 중복 제거: `api_app_id/팀/사용자/action_id/action_ts`를 키로 한 번만 큐에 넣는다. 큐가 가득 차면 키를 지우고 503을 응답해 Slack 재시도가 다시 처리되게 한다

버튼 규약:

- `action_id`: `approval.approve` 또는 `approval.reject`
- `value`: 제안 ID(1~128바이트)
- 카드 생성·전송은 아직 없다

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
| `failed` | 선점 뒤 `Check` 또는 `Run` 실패 | `approved` | `bot.execution_status=failure`, `bot.category=run_failed` 또는 `invalid_arguments` |
| `rejected` | `Reject` 성공 | `rejected` | |
| `refused` | 게이트 검사 거부 | 만료면 `expired`, 그 밖 `pending` | `bot.category=refused`, `bot.refusal=<코드>` |

- 없는 제안에 대한 클릭은 붙일 trace가 없어 기록하지 않는다
- 거부는 `bot.execution_status=success`다. 게이트가 정해진 대로 거부한 정상 처리이고 거부 수는 `bot.refusal`로 센다
- 거부 코드: `self_approval`, `not_allowed`, `sha_mismatch`, `duplicate_click`, `already_executed`, `rejected`, `other`. 오류 문구에는 SHA 같은 값이 섞이므로 코드만 남긴다
- `approval`과 `executed`·`failed`는 한 번의 클릭에서 이 순서로 두 건이 나온다
- span 이름은 `bot.run bot-approval`이다

```go
rec, err := botrecord.New(botrecord.Config{
	Tracer: tp.Tracer("bot-approval"), Version: version,
	Errors: func(err error) { log.Print(err) },
})
gate := approval.New(store, nil).WithRecorder(rec)
```

## 검증

```sh
gofmt -l .
go vet ./...
golangci-lint run
go test -race ./...
```
