package signature

import (
	"slices"
	"strings"
)

const (
	policyPrefix = "policy:"
	// policyAction은 정책 승인을 허용하는 유일한 액션이다. 설정으로 늘리지 않는다.
	policyAction = "post_review_comment"
)

// PolicyApprover는 정책 승인의 승인자 문자열이다.
func PolicyApprover(action, version string) string {
	return policyPrefix + action + "@" + version
}

func hasPolicyApprover(approvers []string) bool {
	return slices.ContainsFunc(approvers, func(a string) bool { return strings.HasPrefix(a, policyPrefix) })
}

// policyAllowed는 정책 승인이 섞인 문서가 「한 명, 허용 액션, 문서와 같은 버전」인지 본다.
func (p Payload) policyAllowed() bool {
	if !hasPolicyApprover(p.Approvers) {
		return true
	}
	return len(p.Approvers) == 1 && p.Action == policyAction &&
		p.Approvers[0] == PolicyApprover(p.Action, p.ActionTypeVersion)
}
