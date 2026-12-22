# bot-approval

봇의 변경 제안을 사람이 버튼으로 승인했는지 확인하고, 승인 문서에 서명하는 게이트입니다. 봇에게는 쓰기 열쇠가 없고, 실행 열쇠는 `bot-guard` 실행기로 옮깁니다. 실행기는 이 저장소의 서명을 검증한 승인만 실행합니다. 그래서 다른 봇 저장소보다 작게 유지하고 더 엄하게 리뷰합니다.

## 역할 변화

| 일 | 지금 | `bot-guard` 이후 |
|---|---|---|
| 승인 규칙(승인자, 자기 승인 금지, N인, 만료, SHA 묶기) | 이 저장소 | 이 저장소 |
| 승인 문서 서명(ed25519) | 없음 | 이 저장소 |
| 쓰기 열쇠 보관과 실행, readback | 이 저장소 핸들러 | `bot-guard` 실행기 |

기존 핸들러(`ipblock` 등)는 `bot-guard`에 같은 동작이 생기면 옮기거나 지웁니다(`bot-loop/bot-guard#20`).

기록 형식과 제안 형식(`{action, target, reason}`)은 `bot-record` 저장소를 따릅니다.

## 게이트가 지키는 것

- 승인자 재확인: 카드를 만든 시점이 아니라 누른 시점에 허용 목록을 다시 본다.
- 자기 승인 금지: 제안을 요청한 사람은 승인할 수 없다.
- 커밋 SHA 묶기: 승인은 제안이 만들어진 커밋에만 유효하다.
- 만료: 기한이 지난 제안은 승인할 수 없다.
- N인 승인: 서로 다른 승인자가 정해진 수만큼 눌러야 한다(차단은 2인).
- 1회 실행: 같은 제안은 한 번만 실행한다. 실패해도 다시 실행하지 않고 새 제안을 만든다.
- 인자 재검증: 실행 직전에 핸들러의 검사기가 대상 값을 다시 본다.

## 아직 없는 것

- 飞书 카드 콜백, Slack Events API(`event_id`), 카드 만들기·보내기, 결과 알림(`Worker.Report` 자리만 있음).
- 승인 문서 ed25519 서명 발급과 공개 키 배포(실행기가 검증).
- 실제 차단 장치 연동, 만료 지난 항목 청소와 해제, 배포 승인·이슈 생성 실행은 `bot-guard` 실행기 쪽에서 한다.
- 실행 결과를 `bot-record` 형식으로 남기는 부분.

## 저장소

제안 상태는 `approval.Store`에 두고, 메모리(`approval.NewMemStore`)와 SQLite(`approval/sqlitestore`) 구현이 있다. SQLite는 재시작해도 선점한 제안을 다시 실행하지 않는다.

```go
store, err := sqlitestore.Open("/var/lib/bot-approval/approval.db")
gate := approval.New(store, nil)
```

## IP 차단

`ipblock.New`가 `block_ip` 핸들러를 만든다. 2인 승인이 필요하고, 사설·예약·너무 넓은 대역과 허용 목록 대역은 실행 직전에 거절한다. 차단 항목에는 반드시 만료를 넣고, 넣은 뒤 `Blocklist.List`로 다시 읽어 확인한다. 확인하지 못하면 `ErrReadbackMismatch`로 실패하고 게이트는 성공으로 기록하지 않는다. 실제 장치는 `ipblock.Blocklist` 구현으로 붙이고, 파일 구현(`ipblock.FileBlocklist`)은 시험과 로컬용이다.

```go
h, err := ipblock.New(ipblock.Config{
	List: &ipblock.FileBlocklist{Path: "blocklist.json"}, TTL: 24 * time.Hour,
	Approvers: isLead,
})
gate.Register("block_ip", h)
```

## Slack 버튼 콜백

`slackcb.NewHandler`가 Slack 버튼(block_actions) 콜백을 받는다. 콜백은 신뢰하지 않는 입력이라 순서대로 거른다. 핸들러는 게이트를 부르지 않고, 3초 안에 200을 답한 뒤 `Job`을 큐에 넣는다. 작업자(`slackcb.Worker`)가 큐에서 꺼내 `Gate.Approve`·`Gate.Reject`를 부른다.

1. 서명 검증: `X-Slack-Signature`(HMAC-SHA256, `v0:<시각>:<원본 본문>`)를 상수 시간으로 비교하고, `X-Slack-Request-Timestamp`가 5분 넘게 어긋나면 거부한다. 응답은 401, 상태 코드만 쓴다.
2. 형식 검사: 본문 64KiB 제한, 버튼 하나, 규약 밖 `action_id`·값 길이 거부(400).
3. 사용자 확인: `Config.Users`가 Slack 사용자를 게이트가 쓰는 사람 ID로 바꾼다. 모르는 사용자는 403. 제안의 `RequestedBy`와 같은 이름 공간이어야 자기 승인 금지가 동작한다.
4. 중복 제거: `api_app_id/팀/사용자/action_id/action_ts`를 키로 한 번만 큐에 넣는다. 큐가 꽉 차면 표시를 지우고 503을 돌려, Slack 재시도가 다시 처리되게 한다.

버튼 규약은 `action_id`가 `approval.approve` 또는 `approval.reject`, `value`가 제안 ID(1~128바이트)다. 카드 만들기와 보내기는 아직 없다.

`MemDeduper`는 프로세스 안에서만 기억한다. 재시작하면 표시가 사라지지만, 같은 클릭이 다시 와도 게이트가 `ErrDuplicateClick`·`ErrAlreadyExecuted`로 막는다. 이 경로에는 변경 실행 권한이 없고, 실행은 게이트의 핸들러만 한다.

## 검증

```sh
gofmt -l .
go vet ./...
golangci-lint run
go test -race ./...
```
