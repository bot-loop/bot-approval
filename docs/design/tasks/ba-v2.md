# 승인 문서 v2 발급 계약

이슈: `bot-loop/bot-approval#12`. 짝 작업: `bot-loop/bot-guard#24`. 결정: `bot-loop/ontology` `docs/decisions/0003-온톨로지-서비스.md` 「승인 문서 v2만 운영」

## 목표

- `signature` 패키지가 승인 문서 v2만 발급한다. v1 발급 코드와 v1 벡터는 지운다
- `bot-guard`와 같은 벡터 파일로 같은 봉투를 낸다
- 정책 승인 문서(승인자 `policy:<action>@<version>`)를 사람 승인과 다른 함수로 발급한다
- Go에서 v2 문서를 검증하는 함수를 둔다. `executor: publisher` 액션은 Go 게시기가 문서를 받으므로 `bot-runtime`이 이 함수를 쓴다

## 범위 밖

- `approval.Proposal`과 저장소 스키마 변경. 액션 버전·파라미터·첨부는 `Config.Action`으로 받는다
- 액션 유형 정의 읽기와 정의에 따른 검사: 파라미터 타입·필수 여부, `target`과 `target.param` 값 일치, 첨부 파라미터와 `attachments` 이름 일치. `Config.Action`을 채우는 쪽과 실행기가 맡는다
- 정책 승인을 언제 허용할지 정하는 게이트 경로(`approval/policy.go`)
- 첨부 바이트의 전달과 보관. 문서에는 이름, SHA-256, 크기만 있다
- nonce 1회 사용 확인. 실행기와 게시기가 맡는다
- `bot-guard`의 Rust 검증기와 벡터 원본 파일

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

발급기는 아래 순서로 필드를 쓴다. 검증기는 필드 순서를 보지 않는다. 13개 모두 필수다.

| 순서 | 필드 | 타입 | 규칙 | 위반 때 `reason` |
|---|---|---|---|---|
| 1 | `proposal_id` | 문자열 | 1~128바이트, 제어 문자 없음 | `length_or_control` |
| 2 | `action` | 문자열 | `^[a-z][a-z0-9_]{0,63}$` | `format` |
| 3 | `target` | 문자열 | 1~1024바이트, 제어 문자 없음 | `length_or_control` |
| 4 | `reason` | 문자열 | 0~4096바이트 | `length` |
| 5 | `bound_sha` | 문자열 | 빈 문자열 또는 소문자 16진 40자·64자 | `format` |
| 6 | `approvers` | 문자열 배열 | 1~16개, 각 1~128바이트, 제어 문자 없음, 서로 다름 | `count`, `length_or_control`, `duplicate`, `policy` |
| 7 | `approved_at` | 정수 | Unix 초, 0 초과 | `not_positive` |
| 8 | `expires_at` | 정수 | `approved_at` 초과, `approved_at + max_ttl_secs` 이하 | `not_after_approved_at`, `exceeds_max_ttl` |
| 9 | `nonce` | 문자열 | 소문자 16진 32자 | `format` |
| 10 | `traceparent` | 문자열 | 빈 문자열 또는 W3C `00-<32hex>-<16hex>-<2hex>` | `format` |
| 11 | `action_type_version` | 문자열 | 소문자 16진 16자 | `format` |
| 12 | `params` | 객체 | 아래 「params」 | `count`, `name`, `duplicate`, `length`, `int_range` |
| 13 | `attachments` | 객체 배열 | 아래 「attachments」 | `count`, `name`, `duplicate`, `sha256`, `size` |

- 길이는 UTF-8 바이트 수다. UTF-8이 아닌 문자열은 발급하지 않고 검증에서도 거부한다
- 필드 검사는 표 순서대로 하고 첫 위반을 돌려준다. `policy` 검사는 `action_type_version` 형식을 확인한 뒤라 맨 끝에 한다

### params

| 항목 | 규칙 |
|---|---|
| 개수 | 0~32. 없으면 `{}` |
| 이름 | `^[a-z][a-z0-9_]{0,63}$`, 중복 없음 |
| 키 순서 | 액션 유형 정의의 `parameters` 순서. 이름순 정렬을 하지 않는다 |
| 값 타입 | 문자열 또는 정수 둘뿐. 소수, 지수 표기, 불리언, `null`, 배열, 객체는 `malformed_payload` |
| 정수 표기 | 10진 정수. `-0`, `1.0`, `1e3`은 `malformed_payload`. int64 밖도 `malformed_payload` |
| 정수 범위 | -9007199254740991 ~ 9007199254740991. int64 안에서 벗어나면 `invalid_field`(`int_range`) |
| 문자열 | 0~8192바이트. 줄바꿈과 제어 문자를 허용한다(`markdown` 파라미터) |
| 값이 없는 선택 파라미터 | 키를 넣지 않는다 |

- 정수 범위는 RFC 8259 6절이 구현 사이에 값이 정확히 같다고 적은 범위다(https://www.rfc-editor.org/rfc/rfc8259#section-6)
- `duration`은 초 단위 정수, `attachment`는 `attachments[].name`과 같은 문자열, 나머지 정의 타입은 `int`만 정수이고 모두 문자열로 싣는다
- 배열 파라미터를 담을 자리가 없다. `create_issue`의 `labels`와 `mute_alert`의 `matchers`는 액션 정의 작업에서 배열을 v2 값으로 더할지 정의에서 뺄지 정한다. 더하면 `bot-guard` 계약, 벡터, 이 문서를 함께 고친다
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

## 공개 인터페이스

```go
const Domain = "bot-loop/approval/v2\x00"
const Version = 2
const MaxEnvelopeBytes = 16 * 1024

// Param은 이름과 값 하나다. 필드는 비공개라 문자열·정수 밖의 값을 만들 수 없다.
type Param struct{ /* 비공개 */ }
func StringParam(name, value string) Param
func IntParam(name string, value int64) Param
func (p Param) Name() string
func (p Param) StringValue() (string, bool)
func (p Param) IntValue() (int64, bool)

// Params는 정의 순서를 지키는 목록이다. map으로 바꾸지 않는다.
type Params []Param

type Attachment struct {
	Name   string
	SHA256 string
	Size   int64
}

// Payload는 기존 10개 필드 뒤에 셋을 더한다.
type Payload struct {
	// ProposalID ... TraceParent (기존과 같음)
	ActionTypeVersion string
	Params            Params
	Attachments       []Attachment
}

// ActionDetail은 제안에 고정된 액션 유형 버전과 인자다.
type ActionDetail struct {
	TypeVersion string
	Params      Params
	Attachments []Attachment
}

// ActionSource는 제안 하나의 ActionDetail을 돌려준다. 제안 뒤에 바뀐 값을 돌려주면 안 된다.
type ActionSource func(rec approval.Record) (ActionDetail, error)

type Config struct {
	// KeyID, Seed, MaxTTL, Random (기존과 같음)
	Action ActionSource // nil이면 Issue·IssuePolicy가 ErrNoActionDetail
}

func (s *Signer) Sign(p Payload) ([]byte, error)
func (s *Signer) Issue(rec approval.Record, now time.Time) ([]byte, error)
func (s *Signer) IssuePolicy(rec approval.Record, now time.Time) ([]byte, error)

func PolicyApprover(action, version string) string

type VerifierConfig struct {
	Keys         map[string]string // key_id → base64url 무패딩 공개 키
	MinApprovers int               // 1 이상
	MaxTTL       time.Duration     // 1초 이상
	ClockSkew    time.Duration     // 0 이상
}
func NewVerifier(cfg VerifierConfig) (*Verifier, error)
func (v *Verifier) Verify(envelope []byte, now time.Time) (Verified, error)

type Verified struct {
	Payload Payload
	KeyID   string
}
type VerifyError struct {
	Code   string // 아래 표의 코드
	Field  string // invalid_field일 때만
	Reason string // invalid_field일 때만
}
```

- `New`, `KeyID`, `PublicKey`, `GuardConfigKey`, 시드 함수는 그대로 둔다. `cmd/approval-pubkey`는 `Action`을 비워 두고 쓰므로 동작이 같다
- `approval.Issuer` 인터페이스는 바뀌지 않는다. `ActionSource`에도 context가 없으므로 네트워크를 쓰는 구현은 자체 타임아웃을 둔다

### 발급 순서

`Issue`:

1. 거절됨, 처리됨, 만료, 승인 수 부족이면 `ErrNotApproved`(기존과 같음)
2. `rec.Approvers`에 `policy:`로 시작하는 값이 있으면 `ErrInvalidPayload`. 사람 ID로 정책 승인을 흉내 내는 경로를 막는다
3. `Config.Action` 호출. nil이거나 오류면 `ErrNoActionDetail`
4. nonce 16바이트 생성
5. `Sign`

`IssuePolicy`:

1. 거절됨, 처리됨, 만료면 `ErrNotApproved`. `rec.Approvers`가 비어 있지 않거나 `Proposal.Required`가 2 이상이어도 `ErrNotApproved`
2. `Config.Action` 호출
3. 승인자를 `PolicyApprover(action, TypeVersion)` 하나로 채우고 nonce 생성 뒤 `Sign`. 허용 액션 밖이면 `Sign`이 `ErrInvalidPayload`를 낸다

`Sign`: 필드 검사 → 직렬화 → 봉투 생성 → 봉투 길이 검사. 어느 단계든 실패하면 봉투를 돌려주지 않는다.

### 직렬화와 해석

- `encoding/json/v2`와 `encoding/json/jsontext`를 쓴다. Go 1.27 표준 라이브러리에 있고 `go.mod`가 `go 1.27`이라 새 의존성이 없다
- v2는 중복 키와 잘못된 UTF-8을 거부하고 키 대소문자를 구분하며 기본값으로 HTML 문자를 이스케이프하지 않는다(https://pkg.go.dev/encoding/json/v2). v1 `encoding/json`은 중복 키를 받아들이고 대소문자를 구분하지 않으므로 해석에 쓰지 않는다
- `Params`는 `MarshalJSONTo`, `UnmarshalJSONFrom`을 직접 구현해 순서와 숫자 표기를 지킨다
- 해석은 `json.RejectUnknownMembers(true)`와 포인터 필드 구조체로 한다. 포인터가 nil이면 누락이나 `null`이므로 `malformed_payload`(봉투는 `malformed_envelope`)
- 다른 언어가 필드에서 payload를 다시 만들 필요는 없다. 서명은 받은 payload 바이트에 대해서만 확인한다

## 오류와 실패 때 동작

발급 쪽:

| 오류 | 조건 | 동작 |
|---|---|---|
| `ErrNotApproved` | 발급할 수 없는 제안 상태 | 문서 없음 |
| `ErrInvalidPayload` | 필드 규칙 위반. 오류 문구에 필드와 `reason` 코드 | 문서 없음 |
| `ErrEnvelopeTooLarge`(신규) | 봉투가 16384바이트 초과 | 문서 없음. 큰 값은 첨부로 옮겨 새 제안을 만든다 |
| `ErrNoActionDetail`(신규) | `Config.Action`이 nil이거나 오류 | 문서 없음. 원인 오류를 `%w`로 함께 감싼다 |
| `ErrBadKeyID`, `ErrBadSeed`, `ErrBadMaxTTL` | 설정 오류(기존) | `New` 실패 |

- 게이트에서 발급이 실패하면 기존대로 `approval.ErrSignFailed`가 되고 제안은 처리됨으로 끝난다. 다시 발급하지 않고 새 제안을 만든다
- 각 필드가 상한 안이어도 봉투는 넘칠 수 있다. `reason` 4096바이트와 8192바이트 파라미터 하나면 17030바이트다. 이 경우 승인을 다 받은 뒤에 실패한다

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

- 7번을 통과하기 전에는 payload를 해석하지 않는다
- 실패하면 `Verified` 영값과 `*VerifyError`를 돌려준다. 호출자는 코드와 관계없이 실행하지 않는다
- `NewVerifier`는 키 없음, 형식이 틀린 `key_id`, 32바이트가 아닌 공개 키, `MinApprovers` 0, `MaxTTL` 1초 미만, 음수 `ClockSkew`에 `ErrBadVerifierConfig`를 낸다

## 공유 벡터

- 원본은 `bot-guard` main의 `testdata/approval/v2/vectors.json`이다. 이 저장소의 `signature/testdata/vectors.json`은 바이트가 같은 사본이고 `signature/vectors_test.go`와 README에 가져온 커밋 SHA를 적는다
- 원소 형식은 지금과 같다: `name`, `envelope`(문자열), `now`, `min_approvers`, `expect`
- 두 구현 작업은 같은 단계라 원본이 늦을 수 있다. 그동안은 `bot-guard` 설계 문서 `docs/design/tasks/bg-v2.md`의 부록에서 꺼낸 파일로 개발하고, PR은 원본이 main에 들어온 뒤 그 사본으로 바꿔 병합한다. 이 저장소에서 벡터 파일을 따로 만들지 않는다
- 이 계약이 확인한 파일은 31개이고 SHA-256은 `8ebc20ab20ab541f1610c4c59531378fee004d43c610e628339025fe6de9e6d4`다. 원본이 다르면 아래 표와 대조하고, 이름이 빠지거나 기대값이 다르면 멈추고 두 이슈에 적는다
- 시드는 RFC 8032 7.1 TEST 1의 공개 테스트 키(https://www.rfc-editor.org/rfc/rfc8032#section-7.1), `key_id`는 `bot-approval-test`, `max_ttl_secs` 86400, `clock_skew_secs` 60. ed25519는 결정적이라 payload 바이트가 같으면 `sig`도 같다

### 통과 벡터

각 블록의 첫 줄은 payload 바이트, 둘째 줄은 봉투의 `sig`다. `<U+2028>`, `<U+007F>`는 그 자리에 이스케이프 없이 들어가는 글자 하나다.

`정상 1명` (`now` 1800000010, `min_approvers` 1)

```text
{"proposal_id":"prop-0001","action":"create_issue","target":"bot-loop/bot-guard","reason":"vector","bound_sha":"","approvers":["alice"],"approved_at":1800000000,"expires_at":1800003600,"nonce":"00112233445566778899aabbccddeeff","traceparent":"00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01","action_type_version":"0123456789abcdef","params":{},"attachments":[]}
sig WqEVnYFEzoMcmib8Prbu-MZdaF5e5orcxWZ4NZm-23VCySGahlQLXOgnsUqP3mENZStunw8XZw0n-PU3Y4L_DA
```

`정상 2명` (`now` 1800000010, `min_approvers` 2)

```text
{"proposal_id":"prop-0001","action":"create_issue","target":"bot-loop/bot-guard","reason":"vector","bound_sha":"","approvers":["alice","bob"],"approved_at":1800000000,"expires_at":1800003600,"nonce":"00112233445566778899aabbccddeeff","traceparent":"00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01","action_type_version":"0123456789abcdef","params":{},"attachments":[]}
sig Nad_0QWVUBnFFEMksr8GBvVpVlSVCsaRwomVpq1OHCXDRcT2kbeEKOx_nAOonOEbx57OmuOL0VUQ3DAramu5Cg
```

`params 정의 순서` (`now` 1800000010, `min_approvers` 2)

```text
{"proposal_id":"prop-0001","action":"block_ip","target":"203.0.113.0/24","reason":"vector","bound_sha":"","approvers":["alice","bob"],"approved_at":1800000000,"expires_at":1800003600,"nonce":"00112233445566778899aabbccddeeff","traceparent":"00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01","action_type_version":"0123456789abcdef","params":{"cidr":"203.0.113.0/24","ttl":86400,"gateway":"gw-1","evidence":"alert:42"},"attachments":[]}
sig hUEkwjEdupjSJykFCeOt8th1983Pxnvfw1UrGmsMXCn3BNGBATXGj0FQ91n69i-IzuV9CXIW1Q88eClHrrqSBg
```

`params 정수 경계` (`now` 1800000010, `min_approvers` 1)

```text
{"proposal_id":"prop-0001","action":"create_issue","target":"bot-loop/bot-guard","reason":"vector","bound_sha":"","approvers":["alice"],"approved_at":1800000000,"expires_at":1800003600,"nonce":"00112233445566778899aabbccddeeff","traceparent":"00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01","action_type_version":"0123456789abcdef","params":{"zero":0,"max":9007199254740991,"min":-9007199254740991},"attachments":[]}
sig xefyq6bUUN7775gOlhfIlbJjYjLNZMabP_QJxYrSH6yIC8eT5tVCAmJqXG8bYtElDUSG8Iwfpz026b3E6sYAAw
```

`문자열 이스케이프` (`now` 1800000010, `min_approvers` 1)

```text
{"proposal_id":"prop-0001","action":"create_issue","target":"bot-loop/bot-guard","reason":"한글 <b>&\"\\/\n\t<U+2028><U+007F>\u0001","bound_sha":"","approvers":["alice"],"approved_at":1800000000,"expires_at":1800003600,"nonce":"00112233445566778899aabbccddeeff","traceparent":"00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01","action_type_version":"0123456789abcdef","params":{"title":"a<b>&c","body":"첫 줄\n둘째 줄"},"attachments":[]}
sig jkQssNvYjieQ0lyupwjgDkryMxaz3xLq8DU-P99WeXuTu53u48lHQm6ICCqRkFX-gJ93yk0CS-xSvb2gsUcoCA
```

`정책 승인과 첨부` (`now` 1800000010, `min_approvers` 1)

```text
{"proposal_id":"prop-0001","action":"post_review_comment","target":"pr:bot-loop/bot-guard#24","reason":"vector","bound_sha":"0123456789abcdef0123456789abcdef01234567","approvers":["policy:post_review_comment@0123456789abcdef"],"approved_at":1800000000,"expires_at":1800003600,"nonce":"00112233445566778899aabbccddeeff","traceparent":"00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01","action_type_version":"0123456789abcdef","params":{"pr":"pr:bot-loop/bot-guard#24","head_sha":"0123456789abcdef0123456789abcdef01234567","comments":"comments.json","summary":"요약"},"attachments":[{"name":"comments.json","sha256":"4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945","size":2}]}
sig ybI5Gi0JLWQmYsjRSPAmhKnC6wFzw-QaV5UKv0xcnRwrWJXy6k4xq8G6pkk8KP0RvHFYGEEB_cE9kznHN5b5Dg
```

- `params 정의 순서`는 `ttl`이 `gateway`보다 앞이라 이름순으로 정렬하면 바이트가 달라진다
- 첨부 `comments.json`의 내용은 `[]` 2바이트다

### 거부 벡터

「정상 1명」을 기준 문서 A, 「정책 승인과 첨부」를 기준 문서 B라고 적는다. 「다시 서명」은 고친 payload에 v2 접두사로 새로 서명한다는 뜻이다. 표에 없으면 `now` 1800000010, `min_approvers` 1.

| 이름 | 만드는 법 | `expect` |
|---|---|---|
| 필드 변조 | A의 payload에서 `bot-guard`를 `bot-guarD`로 바꾸고 `sig`는 그대로 | `bad_signature` |
| v1 접두사로 서명 | A의 payload에 v1 접두사로 서명, `v`는 2 | `bad_signature` |
| 봉투 버전 1 | 위 문서의 `v`를 1로 | `unsupported_version` |
| 만료 | A, `now` 1800003600 | `expired` |
| 승인자 부족 | A, `min_approvers` 2 | `too_few_approvers` |
| payload 모르는 필드 | A의 맨 앞에 `"extra":1` 추가, 다시 서명 | `malformed_payload` |
| payload 필드 누락 | A에서 `attachments` 삭제, 다시 서명 | `malformed_payload` |
| attachments 모르는 필드 | B의 첨부에 `"url":"x"` 추가, 다시 서명 | `malformed_payload` |
| params 중복 키 | A의 `params`를 `{"a":1,"a":2}`로, 다시 서명 | `malformed_payload` |
| params 소수 | `{"a":1.0}` | `malformed_payload` |
| params 지수 | `{"a":1e3}` | `malformed_payload` |
| params 음의 영 | `{"a":-0}` | `malformed_payload` |
| params 불리언 | `{"a":true}` | `malformed_payload` |
| params null | `{"a":null}` | `malformed_payload` |
| params 중첩 | `{"a":{}}` | `malformed_payload` |
| params 정수 범위 밖 | `{"a":9007199254740992}` | `invalid_field` |
| params i64 밖 | `{"a":9223372036854775808}` | `malformed_payload` |
| action_type_version 형식 | A의 버전을 `0123456789ABCDEF`로, 다시 서명 | `invalid_field` |
| 정책 승인 버전 불일치 | B의 승인자를 `policy:post_review_comment@fedcba9876543210`으로, 다시 서명 | `invalid_field` |
| 정책 승인 금지 액션 | A의 승인자를 `policy:create_issue@0123456789abcdef` 하나로, 다시 서명 | `invalid_field` |
| 해석 불가 payload와 위조 서명 | payload는 `not json`, `sig`는 0 64바이트 | `bad_signature` |
| 봉투 모르는 필드 | A의 봉투 맨 앞에 `"alg":"none"` 추가 | `malformed_envelope` |
| 봉투 배열 | A의 봉투를 `[2,key_id,payload,sig]`로 씀 | `malformed_envelope` |
| payload 배열 | A의 payload를 값만 순서대로 담은 배열로 바꾸고 다시 서명 | `malformed_payload` |
| attachments 배열 | B의 첨부 원소를 `[name,sha256,size]`로 바꾸고 다시 서명 | `malformed_payload` |

## 파일별 변경

| 파일 | 변경 |
|---|---|
| `signature/signer.go` | `Domain`, `Version`, `MaxEnvelopeBytes`, `Config.Action`, `Issue`, `IssuePolicy`, `Sign`의 길이 검사, 패키지 주석을 v2로 |
| `signature/payload.go` | `Payload` 필드 셋, `validate` 규칙, `reason` 코드를 위 표의 영문 코드로, 직렬화를 `encoding/json/v2`로 |
| `signature/params.go` (신규) | `Param`, `Params`, `Attachment`와 JSON 변환 |
| `signature/policy.go` (신규) | `PolicyApprover`, 허용 액션 상수, 승인자 검사 |
| `signature/verify.go` (신규) | `Verifier`, 엄격한 해석, `VerifyError` |
| `signature/testdata/vectors.json` | v1 내용을 v2 사본으로 교체 |
| `signature/vectors_test.go` | v2 벡터를 발급과 검증 양쪽에 사용, 출처 SHA 갱신 |
| `signature/issue_test.go`, `signature/payload_test.go` | 새 필드와 `Config.Action`을 채우고 아래 테스트 추가 |
| `signature/params_test.go`, `signature/policy_test.go`, `signature/verify_test.go` (신규) | 아래 테스트 |
| `docs/approval-v2.md` (신규) | 이 문서의 「형식」, 발급·검증 사용 예, 키 교체. README에서 링크 |
| `README.md` | 「승인 문서 서명」 절의 v1 설명과 벡터 출처를 v2로 교체 |
| `cmd/approval-pubkey/**` | 변경 없음. 기존 테스트 통과만 확인 |

- `signature/seed.go`는 고치지 않는다
- Go 파일에 v1 접두사 문자열을 적지 않는다. v1 거부 테스트는 벡터 파일의 「v1 접두사로 서명」, 「봉투 버전 1」을 읽어서 한다

## 안전장치별 테스트

각 안전장치를 빼면 적힌 테스트가 실패해야 한다.

| 안전장치 | 빼는 방법 | 실패해야 하는 테스트 |
|---|---|---|
| 도메인 접두사 v2 | `Domain`을 v1 값으로 되돌림 | `TestVectors_ByteForByte`, `TestVerify_RejectsV1Prefix` |
| 도메인 접두사 v2 | `Domain`을 빈 문자열로 | `TestVectors_ByteForByte` |
| 모르는 필드 거부 | `RejectUnknownMembers` 제거 | `TestVerify_RejectsUnknownField/envelope`, `/payload`, `/attachments` |
| 봉투 크기 상한(발급) | `Sign`의 길이 검사 제거 | `TestSign_RejectsOversizedEnvelope` |
| 봉투 크기 상한(검증) | `Verify`의 1번 검사 제거 | `TestVerify_EnvelopeSizeBoundary` |

- `TestSign_RejectsOversizedEnvelope`: `reason` 4096바이트와 8192바이트 파라미터 하나. 오류는 `ErrEnvelopeTooLarge`, 반환 봉투는 nil
- `TestVerify_EnvelopeSizeBoundary`: 정상 봉투 뒤에 공백을 붙여 16384바이트는 통과, 16385바이트는 `too_large`

함께 두는 테스트:

| 테스트 | 확인하는 것 |
|---|---|
| `TestVectors_ByteForByte` | 통과 벡터 6개는 해석한 `Payload`로 다시 발급한 봉투가 바이트까지 같음. `bad_signature`, `unsupported_version`, `malformed_envelope`를 뺀 25개는 payload 바이트에 다시 서명한 봉투가 같음 |
| `TestVectors_VerifyCodes` | 벡터 전부의 `expect`가 `Verify` 결과와 같음. 위 두 표의 이름 31개를 테스트 안 상수로 고정해 벡터가 빠지면 실패 |
| `TestParams_KeepsDefinitionOrder` | 이름순이 아닌 순서가 직렬화에 그대로 남음 |
| `TestVerify_RejectsDuplicateAndCaseVariantKeys` | 봉투와 payload의 중복 키, `Action` 같은 대소문자 변형 거부 |
| `TestVerify_RejectsMissingAndNullField` | 필드 13개 각각의 누락과 `null` 거부 |
| `TestVerify_DoesNotParsePayloadBeforeSignature` | 서명이 틀리고 payload가 JSON이 아니면 `bad_signature` |
| `TestSign_RejectsInvalidPayload` | 기존 행에 버전, 파라미터, 첨부 규칙 위반 행 추가 |
| `TestIssue_RequiresActionDetail` | `Action`이 nil이거나 오류면 `ErrNoActionDetail`이고 문서 없음 |
| `TestIssue_RejectsPolicyApproverFromClick` | 사람 승인 목록의 `policy:` 값 거부 |
| `TestIssuePolicy_OnlyAllowsListedAction` | `post_review_comment`만 발급, `create_issue`는 `ErrInvalidPayload` |
| `TestIssuePolicy_RefusesUnsignableStates` | 거절됨, 처리됨, 만료, 사람 승인 있음, `Required` 2 |
| `TestNewVerifier_RejectsBadConfig` | 설정 오류 항목마다 `ErrBadVerifierConfig` |

## 검증 명령

```sh
go mod tidy
test -z "$(gofmt -l .)" && go vet ./... && golangci-lint run ./...
go test -race ./signature/... && ! grep -rn 'approval/v1' --include='*.go' .
go test -race ./...
cmp signature/testdata/vectors.json <bot-guard clone>/testdata/approval/v2/vectors.json
```

## 확인한 것

- 이 형식의 시제품(Go 발급기·검증기)이 `bot-guard` 설계 부록의 벡터 31개에서 `expect`와 모두 같은 코드를 냈다. 다시 서명한 봉투 25개와 `Payload`에서 다시 발급한 봉투 6개도 바이트가 같았다. Go 1.27.4, macOS arm64
- `bot-guard` main `8eb1491`의 검증기를 v2로 고친 시제품(Rust 1.100.1)이 처음 26개에서 같은 코드를 냈고 통과 벡터를 다시 서명한 `sig`도 같았다
- 시제품에서 접두사를 v1로 바꾸거나 `RejectUnknownMembers`를 빼면 해당 벡터가 실패했다
- 시제품은 저장소에 넣지 않았다

## 확인 못 한 것

- `bot-guard` 설계 PR(`bot-loop/bot-guard#27`)의 병합본. 작성 시점에는 열려 있었다. 병합본의 형식이 다르면 두 이슈에서 맞춘 뒤 구현한다
- 발급 쪽 길이 검사와 `IssuePolicy`의 동작. 시제품은 17030바이트 봉투가 `too_large`로 거부되는 것만 봤다
- 약한 ed25519 공개 키 거부. Rust 쪽은 설정 단계에서 막지만 Go 표준 `crypto/ed25519`에는 그 검사 함수가 없다. `VerifierConfig.Keys`에는 `approval-pubkey`가 출력한 키만 넣는다
- 실제 액션 유형 정의에서 만든 `ActionDetail`과의 연결. 정의 읽기 작업에서 확인한다
