# bot-approval

봇의 변경 제안을 사람이 버튼으로 승인했을 때만 실행하는 게이트입니다. 봇에게는 쓰기 열쇠가 없고, 열쇠는 이 저장소의 핸들러에만 있습니다. 그래서 다른 봇 저장소보다 작게 유지하고 더 엄하게 리뷰합니다.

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

- Slack·메신저 콜백 서명 검증, 3초 응답, `event_id` 중복 제거.
- 실제 차단 장치(게이트웨이, WAF 등) 연동, 만료 지난 항목 청소와 해제, 배포 승인·이슈 생성 핸들러.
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

## 검증

```sh
gofmt -l .
go vet ./...
go test ./...
```
