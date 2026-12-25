# 승인 문서 v2

`signature` 패키지가 발급하고 검증하는 형식이다. `bot-guard` 검증기와 같다. 설계와 이유는 [design/tasks/ba-v2.md](design/tasks/ba-v2.md), [design/tasks/ba-v2x.md](design/tasks/ba-v2x.md).

## 형식

### 봉투

```json
{"v":2,"key_id":"bot-approval-2027-01","payload":"<base64url 무패딩>","sig":"<base64url 무패딩 64바이트>"}
```

- 서명 대상: `"bot-loop/approval/v2\0"` + payload 바이트. 정규화하지 않는다
- 봉투 전체는 16384바이트 이하. 16384는 통과, 16385는 거부
- 봉투, payload, `attachments` 원소 모두 모르는 필드, 중복 키, 누락 필드, `null`, 뒤에 붙은 비공백 바이트를 거부한다. 키 이름은 대소문자를 구분한다
- base64url은 무패딩만 받고 비정규 꼬리 비트는 거부한다

### payload

발급기는 아래 순서로 필드를 쓴다. 검증기는 필드 순서를 보지 않는다. 15개 모두 필수다.

| 순서 | 필드 | 타입 | 규칙 | 위반 때 `reason` |
|---|---|---|---|---|
| 1 | `proposal_id` | 문자열 | 1~128바이트, 제어 문자 없음 | `length_or_control` |
| 2 | `action` | 문자열 | `^[a-z][a-z0-9_]{0,63}$` | `format` |
| 3 | `target` | 문자열 | 1~1024바이트, 제어 문자 없음 | `length_or_control` |
| 4 | `reason` | 문자열 | 0~4096바이트 | `length` |
| 5 | `bound_sha` | 문자열 | 빈 문자열 또는 소문자 16진 40자·64자 | `format` |
| 6 | `approvers` | 문자열 배열 | 1~16개, 각 1~128바이트, 제어 문자와 쉼표 없음, 서로 다름 | `count`, `length_or_control`, `comma`, `duplicate`, `policy` |
| 7 | `approved_at` | 정수 | Unix 초, 0 초과 | `not_positive` |
| 8 | `expires_at` | 정수 | `approved_at` 초과, `approved_at + max_ttl_secs` 이하 | `not_after_approved_at`, `exceeds_max_ttl` |
| 9 | `nonce` | 문자열 | 소문자 16진 32자 | `format` |
| 10 | `traceparent` | 문자열 | 빈 문자열 또는 W3C `00-<32hex>-<16hex>-<2hex>` | `format` |
| 11 | `action_type_version` | 문자열 | 소문자 16진 16자 | `format` |
| 12 | `params` | 객체 | 아래 「params」 | `count`, `name`, `duplicate`, `length`, `int_range` |
| 13 | `attachments` | 객체 배열 | 아래 「attachments」 | `count`, `name`, `duplicate`, `sha256`, `size` |
| 14 | `card_template` | 정수 | 1 | `unsupported` |
| 15 | `card_sha256` | 문자열 | 소문자 16진 64자. 승인자에게 보여 준 카드의 해시 | `format` |

- 길이는 UTF-8 바이트 수다. UTF-8이 아닌 문자열은 발급하지 않고 검증에서도 거부한다
- 승인자 이름에 쉼표를 받지 않는다. 실행 기록의 `bot.approved_by`가 이름을 쉼표로 이어 적는다. 중복은 모든 이름의 길이, 제어 문자, 쉼표를 본 뒤에 검사한다
- 필드 검사는 표 순서대로 하고 첫 위반을 돌려준다. `policy` 검사는 `action_type_version` 형식을 확인한 뒤라 맨 끝에 한다

### params

| 항목 | 규칙 |
|---|---|
| 개수 | 0~32. 없으면 `{}` |
| 이름 | `^[a-z][a-z0-9_]{0,63}$`, 중복 없음 |
| 키 순서 | 액션 유형 정의의 `parameters` 순서. 이름순 정렬을 하지 않는다 |
| 값 타입 | 문자열, 정수, 문자열 배열. 소수, 지수 표기, 불리언, `null`, 객체는 `malformed_payload` |
| 문자열 배열 | 1~32개, 각 1~1024바이트이고 제어 문자 없음, 서로 다름. 순서가 뜻을 가짐. 문자열이 아닌 요소는 `malformed_payload`, 그 밖은 `list_count`, `list_item`, `list_duplicate` |
| 정수 표기 | 10진 정수. `-0`, `1.0`, `1e3`은 `malformed_payload`. int64 밖도 `malformed_payload` |
| 정수 범위 | -9007199254740991 ~ 9007199254740991. int64 안에서 벗어나면 `invalid_field`(`int_range`) |
| 문자열 | 0~8192바이트. 줄바꿈과 제어 문자를 허용한다(`markdown` 파라미터) |
| 값이 없는 선택 파라미터 | 키를 넣지 않는다 |

- 정수 범위는 RFC 8259 6절이 구현 사이에 값이 정확히 같다고 적은 범위다(https://www.rfc-editor.org/rfc/rfc8259#section-6)
- `duration`은 초 단위 정수, `attachment`는 `attachments[].name`과 같은 문자열, 나머지 정의 타입은 `int`만 정수이고 모두 문자열로 싣는다
- 문자열 배열은 `create_issue`의 `labels`, `mute_alert`의 `matchers` 같은 목록에 쓴다. 정수 배열과 중첩 배열은 받지 않는다. 값이 없으면 빈 배열 대신 키를 뺀다
- 문자열 8192바이트는 `post_review_comment`의 `summary` 상한 8KiB에 맞춘 값이다

### attachments

| 필드 | 규칙 |
|---|---|
| `name` | `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`. 경로 구분자가 없고 문서 안에서 중복되지 않음 |
| `sha256` | 첨부 바이트의 SHA-256, 소문자 16진 64자 |
| `size` | 1~1048576바이트 |

- 개수 0~8. 없으면 `[]`이고 `null`로 쓰지 않는다
- 원소의 키 순서는 `name`, `sha256`, `size`

### 정책 승인

- 승인자 문자열: `policy:<action>@<action_type_version>`
- `policy:`로 시작하는 승인자가 하나라도 있으면 아래 셋을 모두 만족해야 한다. 어기면 `approvers` 필드의 `policy` 위반
  - 승인자가 정확히 한 명
  - `action`이 `post_review_comment`
  - 문자열이 문서의 `action`, `action_type_version`으로 만든 값과 같음
- 허용 액션은 코드 상수다. 설정으로 늘리지 않는다
- `MinApprovers`가 1이면 정책 승인 하나로 승인자 수 검사를 통과한다. 사람 승인이 필요한 액션을 실행하는 쪽은 `policy:` 승인자가 있는 문서를 따로 거부한다. `bot-guard`는 허용 목록 단계(`bot-guard#4`)에서 거부한다

## 승인 카드

정규 표현의 원본은 `bot-guard` `docs/design/tasks/bg-v2x.md` 「카드 정규 표현」, 화면은 [design/tasks/ba-v2x.md](design/tasks/ba-v2x.md) 「카드 화면」이다.

- 해시: SHA-256(`"bot-loop/approval-card\0"` + 정규 표현), 소문자 16진 64자
- `action` 영역은 정의와 서명되는 값에서 만든다. 봇이 쓴 `reason`은 `untrusted`에만 들어간다
- 정의(`ActionDefs`)에 없는 파라미터나 겹치는 파라미터가 있으면 카드를 만들지 않는다(`ErrCard`)

```go
c, err := signer.Card(proposal) // 정의가 없으면 ErrActionDef, 인자를 못 얻으면 ErrNoActionDetail
msg, err := card.New(c, card.View{ProposalID: proposal.ID, RequestedBy: proposal.RequestedBy, Required: 2, ExpiresAt: proposal.ExpiresAt})
proposal.CardSHA256, err = c.SHA256()
err = gate.Propose(ctx, proposal) // 그 뒤 msg를 보냄. 전송은 아직 없음
```

- 각 오류를 확인한다. 카드나 메시지를 못 만들면 제안을 접수하지 않는다
- `View.Required`는 호출자가 넣는다. 게이트가 핸들러의 `MinApprovals`로 올린 값과 같게 넣는다
- 클릭은 `Gate.ApproveCard`에 버튼의 해시를 넘긴다. 저장한 해시와 다르면 `approval.ErrCardMismatch`

## 발급

```go
signer, err := signature.New(signature.Config{
	KeyID: "bot-approval-2027-01", Seed: seed, MaxTTL: 24 * time.Hour,
	Actions: defs, // signature.NewActionDefs로 만든 정의
	Action:  func(rec approval.Record) (signature.ActionDetail, error) {
		return signature.ActionDetail{
			TypeVersion: "0123456789abcdef",
			Params: signature.Params{
				signature.StringParam("cidr", rec.Proposal.Target),
				signature.IntParam("ttl", 86400),
			},
		}, nil
	},
})
envelope, err := signer.Issue(rec, time.Now())       // 사람 승인. approval.Issuer 구현
envelope, err = signer.IssuePolicy(rec, time.Now())  // 정책 승인. 호출 시점은 게이트가 정한다
```

- 서명 전에 그 시점의 정의와 인자로 카드를 다시 만들어 제안의 `CardSHA256`과 비교한다. 다르거나 비어 있으면 `approval.ErrCardMismatch`이고 서명하지 않는다
- `ActionSource`는 제안 뒤에 바뀐 값을 돌려주지 않는다. context가 없으므로 네트워크를 쓰면 자체 타임아웃을 둔다

| 오류 | 조건 |
|---|---|
| `ErrNotApproved` | 거절됨, 처리됨, 만료, 승인 수 부족. `IssuePolicy`는 사람 승인이 있거나 `Required` 2 이상도 포함 |
| `ErrInvalidPayload` | 필드 규칙 위반. 문구에 필드와 `reason` 코드 |
| `ErrEnvelopeTooLarge` | 봉투 16384바이트 초과. 큰 값은 첨부로 옮겨 새 제안을 만든다 |
| `ErrNoActionDetail` | `Config.Action`이 nil이거나 오류 |
| `ErrActionDef` | 정의 규칙 위반, 또는 `(action, version)`의 정의가 없음 |
| `ErrCard` | 정의에 없거나 겹치는 파라미터 |
| `approval.ErrCardMismatch` | 다시 만든 카드의 해시가 승인자가 본 카드와 다름 |

- 각 필드가 상한 안이어도 봉투는 넘칠 수 있다(`reason` 4096바이트와 8192바이트 파라미터 하나). 게이트에서는 승인을 다 받은 뒤 `approval.ErrSignFailed`로 끝난다

## 검증

```go
verifier, err := signature.NewVerifier(signature.VerifierConfig{
	Keys:         map[string]string{"bot-approval-2027-01": publicKey},
	MinApprovers: 1, MaxTTL: 24 * time.Hour, ClockSkew: time.Minute,
	Actions: defs, // 발급 쪽에서 받지 않고 따로 고정한 정의. 비어 있으면 모든 문서를 거부
})
verified, err := verifier.Verify(envelope, time.Now())
var verr *signature.VerifyError
if errors.As(err, &verr) {
	log.Print(verr.Code, verr.Field, verr.Reason) // 코드와 관계없이 실행하지 않는다
}
```

검증 쪽. 코드 이름과 검사 순서는 `bot-guard` `ApprovalError::code()`와 같다.

| 순서 | 코드 | 조건 |
|---|---|---|
| 1 | `too_large` | 봉투 16384바이트 초과 |
| 2 | `malformed_envelope` | 봉투 해석 실패 |
| 3 | `unsupported_version` | `v`가 2가 아님 |
| 4 | `unknown_key` | 설정에 없는 `key_id` |
| 5 | `malformed_signature` | `sig`가 base64url 64바이트가 아님 |
| 6 | `malformed_envelope` | `payload`가 base64url이 아님 |
| 7 | `bad_signature` | 서명 불일치. 접두사가 다른 문서도 여기 |
| 8 | `malformed_payload` | payload 해석 실패 |
| 9 | `invalid_field` | 필드 규칙 위반 |
| 10 | `not_yet_valid` | `approved_at > now + ClockSkew` |
| 11 | `expired` | `now >= expires_at` |
| 12 | `too_few_approvers` | 승인자 수가 `MinApprovers` 미만 |
| 13 | `unknown_action_type` | `(action, action_type_version)`의 정의가 없음 |
| 14 | `card_mismatch` | 다시 만든 카드의 해시가 `card_sha256`과 다름 |

- 7번을 통과하기 전에는 payload를 해석하지 않는다
- 실패하면 `Verified` 영값과 `*VerifyError`를 돌려준다. 호출자는 코드와 관계없이 실행하지 않는다
- `NewVerifier`는 키 없음, 형식이 틀린 `key_id`, 32바이트가 아닌 공개 키, `MinApprovers` 0, `MaxTTL` 1초 미만, 음수 `ClockSkew`에 `ErrBadVerifierConfig`를 낸다

- nonce 1회 사용 확인과 첨부 바이트의 SHA-256·크기 비교는 호출자(게시기, 실행기)가 한다
- 사람 승인이 필요한 액션을 실행하는 쪽은 `policy:` 승인자가 있는 문서를 따로 거부한다
- `Keys`에는 `approval-pubkey`가 출력한 키만 넣는다. Go 표준 `crypto/ed25519`에는 약한 공개 키 검사가 없다

## 키 교체

1. 새 시드로 `go run ./cmd/approval-pubkey -key-id <새 key_id> -seed-file <경로>` 실행
2. 출력한 조각을 `bot-guard` `guard.toml`의 `[approval]` 아래에 더한다. Go 검증기를 쓰는 곳은 `VerifierConfig.Keys`에 더한다
3. 서명자의 `KeyID`와 시드를 새 것으로 바꾼다
4. 옛 키로 서명한 문서의 `expires_at`이 지난 뒤 옛 키를 지운다. 키를 바로 지우면 폐기가 된다
