# approval-gate HTTP 인터페이스

부르는 쪽이 볼 문서. 실행 방법과 설정 키는 [README.md](../README.md) 「approval-gate 실행」, 결정의 이유는 [design/gate-service.md](design/gate-service.md) 「#21 승인 게이트 서비스」.

| 호출자 | 경로 | 하는 일 |
|---|---|---|
| `ontology` | `POST /v1/proposals` | 제안 접수 |
| `runtime` | `POST /v1/interactions` | 승인·거절 버튼 전달 |
| 없음(인증 없음) | `GET /healthz`, `GET /readyz` | 살아 있는지, 저장소를 읽는지 |

`approval-gate`가 부르는 것(호출자 `approval`): 온톨로지의 제안 API `GET /v1/proposals/<ID>`, 이슈 조회 API `GET /v1/issues/<Issue 객체 ID>`.

## 요청 서명

Go에서는 `reqauth.Sign(request, body, caller, key, time.Now())`.

- 머리글: `X-Bot-Loop-Caller`, `X-Bot-Loop-Timestamp`(Unix 초), `X-Bot-Loop-Signature`(`v1=<소문자 16진 64자>`). 각각 정확히 한 번
- 서명 대상: `"bot-loop/request/v1\0"` + 호출자 + `\n` + 시각 + `\n` + 메서드 + `\n` + 요청 URI(경로와 질의) + `\n` + 본문 바이트
- 알고리즘: HMAC-SHA256. 키는 32바이트(16진 64자), 호출자마다 하나나 둘(둘은 교체 기간)
- 시각은 서버 시각의 앞뒤 300초까지
- 300초 안의 재전송은 막지 않음. 접수는 같은 결과를 돌려주고, 클릭은 `duplicate_click`이나 `already_executed`로 끝남
- `runtime` 키를 가진 쪽은 아무 Slack 사용자의 클릭을 만들 수 있음. 관문만 갖고 모델을 부르는 워커에는 주지 않음

고정값: 키 `0b` 32번 반복, 호출자 `ontology`, 시각 `1800000000`, `POST /v1/proposals`, 본문 `{"proposal_id":"prop-0001"}`

```sh
printf 'bot-loop/request/v1\0ontology\n1800000000\nPOST\n/v1/proposals\n{"proposal_id":"prop-0001"}' |
  openssl dgst -sha256 -mac HMAC -macopt hexkey:$(printf '0b%.0s' $(seq 32))
```

```text
v1=f3664c7f8674c8481cb04aaef20db9de438be42eb7081727ddda2595d289389f
```

## 공통 응답

- `application/json`. 오류 본문은 `{"code":"<코드>"}`뿐
- 표에 없는 경로와 메서드는 Go 표준 라우터의 404·405(글 본문)

| 상태 | `code` | 조건 |
|---|---|---|
| 400 | `bad_request` | 본문 형식 오류. 접수 요청의 모르는 필드, 중복 키, ID 형식 위반 |
| 401 | `unauthorized` | 서명 확인 실패. 어느 검사인지 구분하지 않음 |
| 403 | `wrong_caller` | 다른 호출자의 경로 |
| 413 | `too_large` | 본문 상한 초과 |

## POST /v1/proposals

- 본문 4KiB 이하: `{"proposal_id":"prop-0001"}`
- ID는 `^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`
- 제안이 원본에 커밋된 뒤에 부름

201(새 접수)과 200(같은 제안을 다시 접수)의 본문은 같다. `message`는 Slack 메시지 본문(`text`, `blocks`)이고 게시기가 그대로 올린다.

```json
{"proposal_id":"prop-0001","card_sha256":"<64자>","message":{"text":"승인 요청: create_issue","blocks":[]}}
```

| 상태 | `code` | 조건 |
|---|---|---|
| 404 | `unknown_proposal` | 원본에 없음 |
| 409 | `proposal_conflict` | 같은 ID가 있는데 내용이나 카드가 다름, 이미 선점·거절됨, 기한 지남 |
| 422 | `invalid_proposal` | 원본 응답의 필드 누락·형식, 요청자 규칙 위반, `traceparent` 없음, 카드를 만들 수 없는 인자 |
| 422 | `unknown_action` | 액션 파일에 `(action, version)`이 없음 |
| 422 | `bound_sha_unsupported` | `bound_sha`가 있음. 클릭 시점의 커밋을 다시 읽는 코드가 없음 |
| 422 | `card_too_large`, `expired` | 카드가 Slack 상한을 넘음, 기한 지남 |
| 503 | `proposal_unavailable`, `store_unavailable` | 원본이나 DB 오류. 다시 부르면 됨 |

## POST /v1/interactions

- 본문 256KiB 이하: Slack `block_actions` payload JSON 그대로(Socket Mode 메시지의 `payload` 값). 고치지 않고 넘김
- 요청 안에서 끝까지 처리함. 부른 쪽이 먼저 끊어도 서명과 전달은 마치고, 결과는 다시 보낸 요청의 `refused`로 알 수 있음

200의 본문:

```json
{"outcome":"recorded","code":"","approvals":1,"required":2}
```

| 상태 | `outcome` | `code` | 뜻 |
|---|---|---|---|
| 200 | `recorded` | | 승인을 기록함. 수가 모자람 |
| 200 | `signed` | | 승인 문서를 발급하고 전달함 |
| 200 | `rejected` | | 거절함. `approvals`, `required`는 0 |
| 200 | `refused` | `self_approval`, `not_allowed`, `owner_unknown`, `duplicate_click`, `already_executed`, `rejected`, `card_mismatch`, `sha_mismatch`, `expired`, `other` | 게이트가 거부함. `owner_unknown`은 이슈 대상의 소유 팀이 설정에 없거나 온톨로지에 이슈가 없어 아무도 승인·거절할 수 없음 |
| 200 | `failed` | `sign_failed`, `delivery_failed` | 제안이 처리됨으로 끝남. 새 제안이 필요함 |
| 403 | | `wrong_app` | `api_app_id`가 승인 앱과 다름 |
| 403 | | `unknown_user` | 사용자 파일에 없는 `<팀 ID>/<사용자 ID>` |
| 404 | | `unknown_proposal` | 접수하지 않은 제안 |
| 409 | | `proposal_changed` | 원본 내용이 접수 때와 다름 |
| 503 | | `proposal_unavailable`, `role_unavailable`, `store_unavailable` | 판단하지 못함. 다시 누르면 됨. 커밋 응답만 잃은 경우의 다음 클릭은 `already_executed`이고 새 제안이 필요함 |

## 제안 API 응답 형식

`approval-gate`가 `ontology` 쪽에 요청하는 형식. 온톨로지 API가 아직 없어 이 저장소의 제안이다.

```json
{"proposal_id":"prop-0001","action_type":"create_issue","action_type_version":"0123456789abcdef",
 "target":"bot-loop/bot-guard","params":{"tracker":"github","container":"bot-loop/bot-guard","title":"느린 엔드포인트","labels":["p1"]},"attachments":[],
 "reason":"p95 3초","bound_sha":"","requested_by":"bot:ops-board","on_behalf_of":"person:alice",
 "expires_at":1800003600,"traceparent":"00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"}
```

- 열두 필드 모두 필수, `null`과 중복 키 거부, 모르는 필드는 무시
- `expires_at`은 Unix 초, 응답 본문 256KiB 이하, 리다이렉트는 따라가지 않음
- `create_issue`의 `target`은 `params.container`와, `close_issue`의 `target`은 `params.issue`와 같아야 함. 다르면 클릭이 `owner_unknown`으로 거부됨
- 없는 제안은 404. 다시 시도하지 않음(요청 시간 제한 2초)
- 요청자 규칙: `bot:`과 `person:` `on_behalf_of`면 그 사람, `bot:`이고 빈 값이면 봇, `person:`이고 빈 값이나 같은 값이면 그 사람. 그 밖은 `invalid_proposal`

## 이슈 조회 API 응답 형식

`close_issue`를 누를 때 소유 팀을 찾으려고 한 번 읽는다. 주소와 키는 제안 API와 같다. 온톨로지 질의 API(`bot-loop/ontology#27`)가 아직 없어 이 저장소의 제안이다.

`GET /v1/issues/issue:I_kwDOexample`

```json
{"id":"issue:I_kwDOexample","tracker":"github","key":"bot-loop/bot-guard#1","repo":"bot-loop/bot-guard","stale":false}
```

- 다섯 필드 모두 필수, `null`과 중복 키 거부, 모르는 필드는 무시. `id`는 요청한 값과 같아야 함
- `tracker`, `key`는 `Issue` 객체의 속성. `repo`는 `issue_in`이 가리키는 `Repo`의 `full_name`이고 링크가 없으면(Jira 포함) 빈 글자
- `stale`은 신선도 목표를 넘겼는지. 참이면 `role_unavailable`로 거부함. 다른 저장소나 프로젝트로 옮긴 이슈를 옛 소유 팀이 승인하는 일을 막음
- 없거나 지워졌거나 `approval`이 볼 수 없는 이슈는 404. 클릭은 `owner_unknown`으로 거부됨
- 404가 아닌 오류와 형식 오류는 `role_unavailable`. 다시 시도하지 않음(요청 시간 제한 2초, 본문 256KiB 이하, 리다이렉트는 따라가지 않음)
- ID는 `^issue:[A-Za-z0-9_=-]+$`. 다르면 부르지 않고 `owner_unknown`

## 승인 문서 전달

- `APPROVAL_OUTBOX_DIR`에 `<제안 ID의 SHA-256 16진>.json`, 권한 0600. 내용은 봉투 바이트 그대로([approval-v2.md](approval-v2.md))
- 임시 파일(`.tmp-*`)에 다 쓴 뒤 이름을 바꿈. 읽는 쪽은 `*.json`만 읽음
- 읽는 쪽은 실행 저장소에 선점을 남긴 뒤 지움. 두 프로세스는 같은 UID로 같은 서버에서 돎
- 전달에 실패하면 문서를 다시 만들지 않음
