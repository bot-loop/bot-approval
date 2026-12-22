package card

import (
	"errors"
	"fmt"
	"regexp"
)

const (
	// ActionApprove·ActionReject는 카드 버튼의 action_id다.
	ActionApprove = "approval.approve"
	ActionReject  = "approval.reject"

	hashLen          = 64
	maxProposalIDLen = 128
)

// ErrBadButtonValue는 버튼 값 형식 오류다.
var ErrBadButtonValue = errors.New("버튼 값 형식 오류")

var hashRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ButtonValue는 `<카드 해시>:<제안 ID>`다. 최대 193바이트.
func ButtonValue(cardSHA256, proposalID string) string {
	return cardSHA256 + ":" + proposalID
}

// ParseButtonValue는 ButtonValue의 역이다. 자리로 나누므로 제안 ID에 `:`이 있어도 갈리지 않는다.
func ParseButtonValue(value string) (cardSHA256, proposalID string, err error) {
	if len(value) <= hashLen+1 || len(value) > hashLen+1+maxProposalIDLen {
		return "", "", fmt.Errorf("%w: 길이 %d", ErrBadButtonValue, len(value))
	}
	cardSHA256, proposalID = value[:hashLen], value[hashLen+1:]
	if !hashRE.MatchString(cardSHA256) || value[hashLen] != ':' {
		return "", "", fmt.Errorf("%w: 카드 해시 자리", ErrBadButtonValue)
	}
	return cardSHA256, proposalID, nil
}
