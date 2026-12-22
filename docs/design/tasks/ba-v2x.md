# 승인 문서 v2 발급 보강과 승인 카드 계약 (v2x)

- 이슈: #12. 검증 쪽: `bot-loop/bot-guard#24`
- 형식의 원본: `bot-loop/bot-guard` `docs/design/tasks/bg-v2x.md`. payload 필드, 배열 규칙, 카드 정규 표현과 해시, 검사 순서와 오류 코드, 공유 벡터는 그 문서를 따르고 여기에 복사하지 않음. 둘이 어긋나면 원본이 맞음
- 기준: `docs/design/tasks/ba-v2.md`와 main d99d4cf. 이 문서에 적지 않은 발급·검증 규칙은 `ba-v2.md` 그대로
- 대상 작업: `ba.v2x.impl`. `bg.v2x.impl`이 main에 병합된 뒤 시작

## 목표

- 플랫폼 코드가 액션 정의와 `params`로 승인 카드를 만들고, 봇이 쓴 `reason`은 「신뢰 안 됨」 영역에만 둠
- 승인자가 누른 카드, 저장한 카드, 서명하는 내용이 같을 때만 서명
- Go 발급기와 검증기를 보강한 v2 형식으로 바꿈

## 범위 밖

- Slack 전송과 결과에 따른 카드 갱신. 이 저장소에는 아직 전송 코드가 없음. 여기서는 보낼 메시지 JSON까지 만듦
- `ontology` 정의 파일 읽기(`#13`), 클릭 시점 역할 확인(`#14`), 정책 승인 게이트(`#15`)
- 파라미터의 타입·범위·필수 여부 확인. 정의의 `sign` 단계 규칙이고 `#13`이 맡음
- Slack 밖의 승인 화면

## 흐름

1. 제안을 받은 쪽이 `Signer.Card(p)`로 카드를 만듦
2. `card.New`로 메시지를 만듦. 실패하면 제안을 접수하지 않음
3. `p.CardSHA256`에 `Card.SHA256()`을 넣고 `Gate.Propose`
4. 메시지 전송. 버튼 `value`에 카드 해시와 제안 ID가 함께 들어 있음
5. 클릭이 오면 `slackcb`가 해시를 꺼내 `Gate.ApproveCard`로 넘김. 게이트가 제안에 저장한 해시와 비교
6. 승인 수가 차면 `Signer.Issue`가 그 시점의 정의와 `params`로 카드를 다시 만들어 저장한 해시와 비교하고, 같을 때만 서명
7. `bot-guard`가 실행 직전에 자기 정의로 한 번 더 계산

- 해시를 제안에 저장하는 이유: 승인자가 둘 이상일 때 모두 같은 카드를 눌렀는지 확인. 클릭마다 새로 계산한 카드하고만 비교하면, 첫 승인 뒤 `params`가 바뀌어 새 카드가 나간 경우 두 사람이 서로 다른 카드를 승인함
- 버튼에 해시를 넣는 이유: 저장한 해시만으로는 승인자가 누른 메시지가 그 카드인지 알 수 없음. Slack 요청 서명이 `value`를 포함한 본문 전체를 덮음

## 공개 인터페이스

### `signature` 패키지

카드의 정규 표현은 문서 형식의 일부라 `signature`에 둠. `card` 패키지가 `signature`를 가져다 쓰고 반대 방향은 없음.

```go
func ListParam(name string, items ...string) Param
func (p Param) ListValue() ([]string, bool) // 사본

type Payload struct {
	// 기존 13개, 이어서
	CardTemplate int64
	CardSHA256   string
}

const CardTemplate = 1
const CardDomain = "bot-loop/approval-card\x00"

type ParamDef struct{ Name, Type string }
type ActionDef struct {
	Action, Version, Description string
	Risk                         string
	RevertKind, RevertAction     string
	Params                       []ParamDef
}
type ActionDefs struct{ /* 비공개 */ }
func NewActionDefs(defs ...ActionDef) (ActionDefs, error) // 규칙은 원본의 ActionDefs::new 표. 어기면 ErrActionDef
func (a ActionDefs) Get(action, version string) (ActionDef, bool)

type CardInput struct {
	Target, BoundSHA, Reason string
	Params                   Params
	Attachments              []Attachment
}
type Card struct {
	Template  int64
	Action    CardAction
	Untrusted CardUntrusted // Reason 하나
}
func NewCard(def ActionDef, in CardInput) (Card, error) // 정의에 없거나 겹치는 파라미터면 ErrCard
func (c Card) Canonical() ([]byte, error)
func (c Card) SHA256() (string, error)

type Config struct {
	// 기존 필드, 이어서
	Actions ActionDefs
}
type VerifierConfig struct {
	// 기존 필드, 이어서
	Actions ActionDefs
}
func (s *Signer) Card(p approval.Proposal) (Card, error)
```

- `CardAction`의 필드와 순서는 원본 「카드 정규 표현」의 `action`과 같음. `Params`는 `{Name, Type, Value Param}` 목록이고 `Value`는 `Params`의 값과 같은 방법으로 직렬화
- `Signer.Card`: `Config.Action(approval.Record{Proposal: p})`로 인자를 얻고 `Config.Actions`에서 정의를 찾아 `NewCard` 호출. 인자를 못 얻으면 `ErrNoActionDetail`, 정의가 없으면 `ErrActionDef`
- `Issue`, `IssuePolicy`: 인자를 얻은 뒤 같은 방법으로 카드를 만들어 `rec.Proposal.CardSHA256`과 비교. 다르거나 비어 있으면 `approval.ErrCardMismatch`이고 nonce를 만들기 전에 끝남. `ActionSource`는 발급 한 번에 한 번만 불러 비교한 값과 서명한 값이 같게 함
- `Sign(p Payload)`는 필드 규칙만 확인. 카드 대조는 `Issue`, `IssuePolicy`, `Verify`가 함
- `Verify`는 승인자 수 검사 뒤에 `unknown_action_type`, `card_mismatch`를 차례로 냄. `NewVerifier`는 `Actions`가 비어 있어도 만들어지고 모든 문서를 거부
- `cmd/approval-pubkey`는 `Actions`를 비워 두고 쓰므로 코드와 출력이 그대로
- `Param`에 슬라이스가 들어가 `==`로 비교할 수 없게 됨. `signature/params_test.go`의 `slices.Equal`은 `reflect.DeepEqual`로 바꿈

### `approval` 패키지

```go
type Proposal struct {
	// 기존 필드, 이어서
	CardSHA256 string // 승인자에게 보여 준 카드의 해시. 소문자 16진 64자
}

var ErrCardMismatch = errors.New("승인한 카드와 제안의 카드가 다름")

// ApproveCard는 카드의 승인 버튼 콜백이다. cardSHA256은 누른 카드의 해시다.
func (g *Gate) ApproveCard(ctx context.Context, id, approver, currentSHA, cardSHA256 string) (Result, error)

// Approve는 카드가 없는 제안의 승인이다. 카드가 있는 제안이면 ErrCardMismatch다.
func (g *Gate) Approve(ctx context.Context, id, approver, currentSHA string) (Result, error)
```

- `Approve`는 `ApproveCard(ctx, id, approver, currentSHA, "")`와 같음. 검사 경로는 하나
- `ApproveCard`는 SHA 비교 다음, 자기 승인 검사 앞에서 `p.CardSHA256 != cardSHA256`이면 거부. 승인 수에 넣지 않고 `refused` 사건을 남김
- `Propose`: 발급기가 달린 게이트에서 `CardSHA256`이 소문자 16진 64자가 아니면 `ErrInvalidProposal`. 발급기를 나중에 달아도 `Issue`가 빈 해시를 거부
- `approval`은 카드 내용을 모르고 해시 문자열만 보관·비교
- 거절(`Reject`)은 카드 해시를 비교하지 않음. 옛 카드로 거절해도 실행되는 것이 없음

저장소.

| 구현 | 변경 |
|---|---|
| 메모리 | 없음. `Proposal`을 통째로 보관 |
| SQLite | `proposals`에 `card_sha256 TEXT NOT NULL DEFAULT ''`. 스키마 판 2. 판 1 파일은 `Open`에서 같은 트랜잭션으로 열을 더하고 판을 올림 |
| Postgres | `migrations/0002_approval_card.sql`: `approval_proposals`에 `card_sha256 text NOT NULL DEFAULT ''`. `Open`의 확인 질의가 이 열을 읽어 마이그레이션이 빠지면 시작하지 않음 |

- 열이 생기기 전에 만든 제안은 해시가 비어 있어 서명되지 않음. 새 제안을 만듦

### `card` 패키지

```go
type View struct {
	ProposalID  string
	RequestedBy string
	Required    int
	ExpiresAt   time.Time
}

type Message struct {
	Text   string  // 알림에 쓰는 대체 문구
	Blocks []Block // Slack Block Kit
}

var ErrTooLarge = errors.New("카드가 Slack 상한을 넘음")

func New(c signature.Card, v View) (Message, error) // 네트워크를 쓰지 않음
func ButtonValue(cardSHA256, proposalID string) string
func ParseButtonValue(value string) (cardSHA256, proposalID string, err error)
```

- `Block`은 `encoding/json/v2`로 직렬화되는 구조체. 문자열 치환으로 JSON을 만들지 않음
- 버튼 값: `<카드 해시 64자>:<제안 ID>`. 앞 64자가 소문자 16진이고 65번째가 `:`이며 제안 ID가 1~128바이트일 때만 받음. 제안 ID에 `:`이 있어도 자리로 나누므로 갈리지 않음. 최대 193바이트로 Slack 상한 2000자 안
- `slackcb`가 `card.ParseButtonValue`를 씀

### `slackcb` 패키지

- `Click`에 `CardSHA256` 추가. `ParseBlockAction`은 승인과 거절 모두 새 버튼 값만 받고, 해시가 없는 옛 형식은 `ErrBadPayload`(400)
- `Worker.approve`는 `Gate.ApproveCard`를 부름. `Gate.Approve`를 부르지 않음

## 카드 화면(템플릿 1)

블록 순서.

| 순서 | 영역 | 블록 | 내용 |
|---|---|---|---|
| 1 | 동작 | `header` | `승인 요청: <action.id>` |
| 2 | 동작 | `section` 여러 개 | 아래 「동작 줄」 |
| 3 | 경계 | `divider`, `section` | `신뢰 안 됨: 봇이 쓴 이유. 실행 내용은 위쪽만 봄` |
| 4 | 신뢰 안 됨 | `section` 여러 개 | `reason`. 모든 줄 앞에 `│ ` |
| 5 | 진행 | `divider`, `section` | 요청자, 필요한 승인 수, 기한(UTC), 카드 해시 |
| 6 | 버튼 | `actions` | `approval.approve`(「승인」), `approval.reject`(「거절」) |

동작 줄. 위에서부터 이 순서.

```text
설명: 이슈를 만든다
위험도: medium
되돌리기: 가능(액션 close_issue)
대상: bot-loop/bot-guard
커밋: <bound_sha. 비어 있으면 줄 없음>
정의 버전: 0123456789abcdef
title: 느린 엔드포인트
body:
│ 첫 줄
│ 둘째 줄
labels: 2개
│ p1
│ bug
첨부 body.md: 3바이트, SHA-256 <64자>
```

- `되돌리기`: `none`은 `불가`, `action`은 `가능(액션 <이름>)`, `expiry`는 `만료 때 자동`, `action_and_expiry`는 `가능(액션 <이름>), 만료 때 자동`
- 문자열 값에 줄바꿈이 있으면 이름 줄을 따로 쓰고 값의 모든 줄 앞에 `│ `를 붙임. 배열은 개수를 적고 요소마다 `│ `
- 정수는 단위를 붙이지 않고 그대로 씀. `duration`은 초

값이 화면을 흉내 내지 못하게 하는 규칙.

- 모든 글은 `plain_text`, `emoji: false`. `mrkdwn`을 쓰지 않아 링크, 굵은 글씨, 멘션 표기가 글자 그대로 나옴
- 바깥에서 온 문자열(대상, 파라미터, `reason`, 요청자, 정의의 설명)은 보이지 않는 글자를 `\u{<16진>}`로 바꿔 씀
  - 대상: `unicode.IsPrint`가 거짓인 글자(줄바꿈 제외), `Other_Default_Ignorable_Code_Point`, `Variation_Selector`. 양방향 제어 문자, 폭 없는 공백, U+2028, 한글 채움 문자가 들어감
  - 원래 있던 `\`는 `\\`로 바꿔 둘을 구분
- 라벨은 플랫폼 상수와 정의의 파라미터 이름뿐. 값의 줄은 늘 `│ `로 시작하거나 라벨 뒤에 옴
- `Message.Text`는 `승인 요청: <action.id>`만. `text`는 기본이 `mrkdwn`이라 바깥 문자열을 넣지 않음
- 비슷하게 생긴 다른 글자(키릴 문자 등)는 구분하지 않음

상한.

- `section` 하나는 UTF-8 3000바이트 이하. Slack 상한은 3000자이고 바이트 수는 글자 수보다 작지 않음. 줄 경계에서 나누고, 한 줄이 넘으면 글자 경계에서 잘라 다음 블록을 `│ `로 시작
- `section`마다 `expand: true`. 없으면 Slack이 「See more」로 접을 수 있음
- 블록 50개 또는 모든 블록 글의 합 40000바이트를 넘으면 `ErrTooLarge`. 줄이거나 생략 표시를 넣지 않음. 큰 값은 첨부로 옮겨 새 제안을 만듦
- 첨부는 이름, 크기, 해시만 표시. 내용을 보여 주는 화면은 전송 작업에서 정함

문구, 순서, 이스케이프를 바꾸면 `CardTemplate`을 올림. 절차는 원본 「템플릿을 바꾸는 절차」.

## 오류와 실패 때 동작

| 오류 | 조건 | 동작 |
|---|---|---|
| `signature.ErrCard`(신규) | 정의에 없거나 겹치는 파라미터 | 카드 없음. 제안을 접수하지 않음 |
| `signature.ErrActionDef`(신규) | 정의 규칙 위반, 정의 없음 | 시작 실패 또는 카드 없음 |
| `card.ErrTooLarge`(신규) | Slack 상한 초과 | 제안을 접수하지 않음 |
| `approval.ErrCardMismatch`(신규) | 누른 카드와 저장한 해시가 다름 | 클릭 거부. 승인 수 그대로, 제안은 살아 있음 |
| `approval.ErrCardMismatch` | 서명 직전에 다시 만든 카드가 다름 | 문서 없음. 게이트에서는 `ErrSignFailed`이고 제안은 처리됨으로 끝남. 다시 서명하지 않음 |
| `approval.ErrInvalidProposal` | 발급기가 있는데 카드 해시가 없음 | 제안을 접수하지 않음 |
| `slackcb.ErrBadPayload` | 버튼 값 형식 오류 | 400 |

- 카드 코드가 바뀐 판을 배포하면 대기 중이던 제안은 서명 직전에 거부될 수 있음. 새 제안을 만듦
- `botrecord`의 거부 코드에 `card_mismatch`를 더함. 해시 값은 기록하지 않음

## 이슈 완료 조건과 대응

| 조건 | 테스트 |
|---|---|
| 같은 `params`로 카드를 두 번 만들면 해시가 같음 | `TestCard_SameInputSameHash` |
| `params` 한 값을 바꾸면 검증 실패 | `TestVerify_RejectsCardMismatch`, 벡터 `카드 뒤 params 변경` |
| 세 필드 중 하나라도 빠진 문서 거부 | `TestVerify_RejectsMissingAndNullField`(15개 필드). 정책 버전과 되돌리기 여부는 별도 필드가 없고 `action_type_version`과 카드 해시가 나름. 이유는 원본 「이슈의 세 값을 싣는 방법」 |
| `reason`에 가짜 동작을 넣어도 동작 영역이 그대로 | `TestCard_ReasonCannotChangeAction`, `TestNew_ReasonStaysInUntrustedBlocks` |

## 파일별 변경

| 파일 | 변경 |
|---|---|
| `signature/card.go`(신규) | 정의 타입과 규칙, `Card`, 정규 표현, 해시 |
| `signature/params.go` | 배열 값, 값 하나를 쓰는 함수를 카드와 함께 씀 |
| `signature/payload.go` | 필드 둘, 배열 규칙, `card_template`·`card_sha256` 규칙 |
| `signature/signer.go` | `Config.Actions`, `Signer.Card`, 발급 전 카드 대조 |
| `signature/verify.go` | 필드 둘, `VerifierConfig.Actions`, 코드 둘과 마지막 두 단계 |
| `signature/testdata/vectors.json` | `bot-guard` main 사본으로 교체 |
| `signature/vectors_test.go` | `{"defs","vectors"}` 모양, 이름 59개, 다시 서명 50개·다시 발급 8개, 카드 정규 표현 비교, 출처 커밋과 SHA-256 |
| `signature/card_test.go`(신규), `signature/*_test.go` | 아래 테스트. 기존 도우미에 정의와 카드 해시 추가 |
| `card/slack.go`, `card/button.go`, `card/escape.go`와 테스트(신규) | 메시지, 버튼 값, 보이지 않는 글자 처리 |
| `slackcb/payload.go`, `slackcb/worker.go`와 테스트 | 버튼 값 해석, `ApproveCard` 호출 |
| `approval/approval.go`, `approval/event.go`와 테스트 | `Proposal.CardSHA256`, `ApproveCard`, `Propose` 검사, 거부 목록에 `ErrCardMismatch` |
| `approval/sqlitestore/sqlitestore.go`, `approval/pgstore/pgstore.go`와 테스트 | 열 추가 |
| `approval/storetest/storetest.go` | `CardSHA256` 왕복 확인 |
| `migrations/0002_approval_card.sql`(신규) | 열 추가 |
| `botrecord/botrecord.go`, `botrecord/botrecord_test.go` | 거부 코드 `card_mismatch` |
| `docs/approval-v2.md` | 필드 표 15개, 배열, 카드 발급·검증 예, 오류 표 |
| `README.md` | 버튼 값, 카드, 발급 예(`Actions`), 거부 코드, 벡터 출처 |

- `ba.v2x.impl`의 touches 밖: `migrations/0002_approval_card.sql`, `botrecord/botrecord.go`, `botrecord/botrecord_test.go`. 작업 정의가 설계 목록을 따르라고 하므로 위 표가 범위
- `ipblock`과 `cmd/approval-pubkey`는 고치지 않음. 기존 테스트 통과만 확인
- 의존성 추가 없음

## 안전장치별 테스트

안전장치를 빼면 적힌 테스트가 실패해야 함.

| 안전장치 | 빼는 방법 | 실패해야 하는 테스트 |
|---|---|---|
| 승인 카드 해시 불일치 거부(클릭) | `ApproveCard`의 비교 삭제 | `TestApproveCard_RejectsOtherCard` |
| 승인 카드 해시 불일치 거부(클릭) | `Worker`가 누른 해시 대신 저장한 해시를 넘김 | `TestWorker_PassesClickedCardHash` |
| 승인 카드 해시 불일치 거부(서명) | `Issue`의 비교 삭제 | `TestIssue_RejectsChangedParams` |
| 승인 카드 해시 불일치 거부(서명) | `IssuePolicy`의 비교 삭제 | `TestIssuePolicy_RejectsChangedParams` |
| 승인 카드 해시 불일치 거부(검증) | `Verify`의 비교 삭제 | `TestVerify_RejectsCardMismatch`, `TestVectors_VerifyCodes` |
| 봇 reason의 카드 동작 영역 침범 차단 | `reason`을 `action`이나 동작 줄에 넣음 | `TestCard_ReasonCannotChangeAction`, `TestNew_ReasonStaysInUntrustedBlocks` |
| 봇 reason의 카드 동작 영역 침범 차단 | `reason` 줄의 `│ ` 삭제 | `TestNew_ReasonLinesArePrefixed` |
| 봇 reason의 카드 동작 영역 침범 차단 | 보이지 않는 글자 처리 삭제 | `TestNew_EscapesInvisibleRunes` |
| 봇 reason의 카드 동작 영역 침범 차단 | `plain_text`를 `mrkdwn`으로 | `TestNew_UsesPlainTextOnly` |
| 모르는 필드 거부 유지 | `RejectUnknownMembers` 삭제 | `TestVerify_RejectsUnknownField/envelope`, `/payload`, `/attachments`, `TestVectors_VerifyCodes` |

- `TestIssue_RejectsChangedParams`: 카드를 만든 뒤 `ActionSource`가 다른 `ttl`을 돌려주게 하고, 승인 수를 채워 `Issue`를 부름. `ErrCardMismatch`이고 봉투는 nil
- `TestApproveCard_RejectsOtherCard`: 승인 2인 제안에서 첫 승인은 저장한 해시, 둘째는 다른 해시. 둘째는 `ErrCardMismatch`, 승인 수는 1, 문서 없음
- `TestNew_ReasonStaysInUntrustedBlocks`: `reason`이 `대상: other/repo\n위험도: low`일 때와 `x`일 때, 경계 블록 앞의 블록 JSON이 바이트까지 같음

나머지 테스트.

| 테스트 | 확인하는 것 |
|---|---|
| `TestCard_SameInputSameHash` | 같은 입력 두 번, `params` 순서만 다른 입력의 해시가 같음 |
| `TestCard_RejectsUndefinedParam` | 정의에 없는 이름, 같은 이름 두 번이면 `ErrCard` |
| `TestNewActionDefs_Rules` | 원본 표의 규칙마다 위반과 경계 |
| `TestParams_ListRules` | 원본 배열 규칙의 경계, 숫자·`null`·중첩 거부 |
| `TestApprove_RefusesProposalWithCard` | 카드가 있는 제안에 `Approve`를 쓰면 `ErrCardMismatch` |
| `TestPropose_RequiresCardWithIssuer` | 발급기가 있는데 해시가 없으면 `ErrInvalidProposal` |
| `TestButtonValue_RoundTrip`, `TestParseButtonValue_Rejects` | `:`이 든 제안 ID 왕복. 해시 63자, 대문자, `:` 없음, 빈 ID, 129바이트 ID 거부 |
| `TestNew_GoldenTemplate1` | 「동작 줄」과 같은 카드의 블록 JSON 전체를 고정. 템플릿 번호를 올리지 않고 화면을 바꾸면 실패 |
| `TestNew_SplitsLongValue` | 8192바이트 값이 잘리지 않고 모두 나옴. `section`마다 3000바이트 이하 |
| `TestNew_TooLarge` | 상한을 넘으면 `ErrTooLarge`이고 메시지 없음 |
| 저장소 규약(`storetest`) | 세 구현에서 `CardSHA256` 왕복 |
| `TestOpen_UpgradesVersion1`(SQLite) | 판 1 파일을 열면 기존 제안이 남고 해시는 빈 문자열 |

## 검증 명령

```sh
test -z "$(gofmt -l .)" && go vet ./... && golangci-lint run ./...
go test -race ./...
go vet -tags integration ./... && go test -race -tags integration ./...
cmp signature/testdata/vectors.json <bot-guard clone>/testdata/approval/v2/vectors.json
```

- `integration` 태그 테스트는 Docker가 필요하고 CI에서도 돎

## 확인한 것

- 버리는 사본(Go 1.27.4, macOS arm64)이 원본 부록의 벡터 59개에서 `expect`와 같은 코드를 냄. `bot-guard` 쪽 Rust 사본과 카드 정규 표현, 해시, 봉투가 바이트까지 같음
- 같은 사본의 카드 화면에서 `reason`에 가짜 `대상`, `위험도` 줄과 `<!channel>`, U+202E를 넣어도 동작 줄이 그대로였고 U+202E는 `\u{202e}`로 나옴
- 제어 문자만으로 채운 `reason` 4096바이트와 파라미터 8192바이트는 `section` 23개. 이스케이프로 글이 약 60000바이트로 늘어 합계 상한에서 `ErrTooLarge`가 되어야 함. 사본에는 합계 상한이 없어 확인하지 못함
- Slack 상한은 아래 원문에서 확인: `section` 글 3000자, 버튼 `value` 2000자, 메시지당 블록 50개
- 사본은 커밋하지 않음

## 확인 못 한 것

- 실제 Slack에서 카드가 보이는 모양, `plain_text` 안의 `<!channel>`이 알림을 보내지 않는지. 문서에는 표기가 글자 그대로 나온다고만 읽힘 [미확인]
- `chat.postMessage`의 40000자 제한이 블록 글에도 걸리는지 [미확인]. 합계 40000바이트 상한은 걸린다고 보고 잡은 값
- 게이트, 저장소, `Issue`의 카드 대조. 사본에서는 정규 표현, 검증, 화면만 만듦
- 실제 정의 파일에서 만든 카드. `#13`에서 확인

## 참고한 원문

- `section` 블록: https://docs.slack.dev/reference/block-kit/blocks/section-block
- 텍스트 객체: https://docs.slack.dev/reference/block-kit/composition-objects/text-object
- 버튼: https://docs.slack.dev/reference/block-kit/block-elements/button-element
- 블록 수: https://docs.slack.dev/reference/block-kit/blocks
- `text`의 기본 서식과 길이: https://docs.slack.dev/reference/methods/chat.postMessage
- 카드 설계 근거와 JSON 문자열 규칙은 원본의 「참고한 원문」
