// Package proposalapi는 온톨로지 API에서 제안 내용과 이슈를 읽는다. 응답 형식은 docs/gate-api.md에 적는다.
package proposalapi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/bot-loop/bot-approval/approval"
	"github.com/bot-loop/bot-approval/reqauth"
	"github.com/bot-loop/bot-approval/signature"
)

const (
	// Caller는 온톨로지 API를 부를 때 쓰는 호출자 이름이다.
	Caller = "approval"

	defaultTimeout = 2 * time.Second
	maxBodyBytes   = 256 << 10
)

// Config는 클라이언트 설정이다.
type Config struct {
	BaseURL string // https. 루프백 주소만 http 허용
	Key     reqauth.Key
	Roots   *x509.CertPool // nil이면 시스템 인증서
	Timeout time.Duration  // 0이면 2초
	Now     func() time.Time
}

// Client는 온톨로지 API 클라이언트다. 다시 시도하지 않는다.
type Client struct {
	base string
	key  reqauth.Key
	http *http.Client
	now  func() time.Time
}

var _ approval.ProposalSource = (*Client)(nil)

// New는 주소를 검사하고 클라이언트를 만든다.
func New(cfg Config) (*Client, error) {
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("제안 API 주소는 사용자 정보·질의 없는 절대 URL이어야 함")
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !loopback(u.Hostname())) {
		return nil, errors.New("제안 API 주소는 https여야 함(http는 루프백만)")
	}
	if cfg.Key == (reqauth.Key{}) {
		return nil, errors.New("제안 API 키가 없음")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if cfg.Roots != nil {
		transport.TLSClientConfig = &tls.Config{RootCAs: cfg.Roots, MinVersion: tls.VersionTLS12}
	}
	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = defaultTimeout
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &Client{
		base: strings.TrimSuffix(cfg.BaseURL, "/"),
		key:  cfg.Key,
		now:  now,
		http: &http.Client{
			Transport: transport, Timeout: timeout,
			// 리다이렉트를 따라가면 서명한 요청이 다른 주소로 간다.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Proposal은 approval.ProposalSource 구현이다. Required와 CardSHA256은 비워 둔다.
func (c *Client) Proposal(ctx context.Context, id string) (approval.Proposal, error) {
	p, _, err := c.fetch(ctx, id)
	return p, err
}

// Detail은 signature.ActionSource 구현이다. context가 없어 클라이언트의 시간 제한을 쓴다.
func (c *Client) Detail(rec approval.Record) (signature.ActionDetail, error) {
	_, d, err := c.fetch(context.Background(), rec.Proposal.ID)
	return d, err
}

// response는 200 응답이다. 포인터라 빠진 필드와 null을 가려낸다. 모르는 필드는 무시한다.
type response struct {
	ProposalID        *string                  `json:"proposal_id"`
	ActionType        *string                  `json:"action_type"`
	ActionTypeVersion *string                  `json:"action_type_version"`
	Target            *string                  `json:"target"`
	Params            *signature.Params        `json:"params"`
	Attachments       *[]*signature.Attachment `json:"attachments"`
	Reason            *string                  `json:"reason"`
	BoundSHA          *string                  `json:"bound_sha"`
	RequestedBy       *string                  `json:"requested_by"`
	OnBehalfOf        *string                  `json:"on_behalf_of"`
	ExpiresAt         *int64                   `json:"expires_at"`
	TraceParent       *string                  `json:"traceparent"`
}

// invalid는 응답 형식 오류다. 디코더 오류에는 값이 섞일 수 있어 넣지 않는다.
func invalid(reason string) error {
	return fmt.Errorf("%w: %s", approval.ErrInvalidProposal, reason)
}

// get은 GET 하나를 서명해 보내고 200 응답을 out에 읽는다. 404는 missing이고, 응답 형식 오류는 malformed를 감싼다.
func (c *Client) get(ctx context.Context, path string, missing, malformed error, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return err
	}
	reqauth.Sign(req, nil, Caller, c.key, c.now())
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close() //nolint:errcheck // 읽기만 한 본문
	switch res.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return missing
	default:
		return fmt.Errorf("온톨로지 API 응답 상태 %d", res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxBodyBytes+1))
	if err != nil {
		return err
	}
	if len(body) > maxBodyBytes {
		return fmt.Errorf("%w: 응답 본문이 상한을 넘음", malformed)
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("%w: 응답 형식 오류", malformed)
	}
	return nil
}

func (c *Client) fetch(ctx context.Context, id string) (approval.Proposal, signature.ActionDetail, error) {
	var (
		none   approval.Proposal
		detail signature.ActionDetail
		r      response
	)
	err := c.get(ctx, "/v1/proposals/"+url.PathEscape(id), approval.ErrUnknownProposal, approval.ErrInvalidProposal, &r)
	if err != nil {
		return none, detail, err
	}
	if r.ProposalID == nil || r.ActionType == nil || r.ActionTypeVersion == nil || r.Target == nil ||
		r.Params == nil || r.Attachments == nil || r.Reason == nil || r.BoundSHA == nil ||
		r.RequestedBy == nil || r.OnBehalfOf == nil || r.ExpiresAt == nil || r.TraceParent == nil {
		return none, detail, invalid("필드가 빠졌거나 null")
	}
	if *r.ProposalID != id {
		return none, detail, invalid("proposal_id가 요청한 값과 다름")
	}
	requester, ok := requester(*r.RequestedBy, *r.OnBehalfOf)
	if !ok {
		return none, detail, invalid("requested_by와 on_behalf_of 조합")
	}
	detail = signature.ActionDetail{TypeVersion: *r.ActionTypeVersion, Params: *r.Params}
	for _, a := range *r.Attachments {
		if a == nil {
			return none, signature.ActionDetail{}, invalid("attachments에 null")
		}
		detail.Attachments = append(detail.Attachments, *a)
	}
	return approval.Proposal{
		ID: id, Action: *r.ActionType, Target: *r.Target, Reason: *r.Reason, RequestedBy: requester,
		BoundSHA: *r.BoundSHA, TraceParent: *r.TraceParent, ExpiresAt: time.Unix(*r.ExpiresAt, 0).UTC(),
	}, detail, nil
}

// requester는 자기 승인 금지가 비교할 요청자 하나를 고른다. 사람 둘이 섞이면 둘 중 하나를 놓치므로 거부한다.
func requester(requestedBy, onBehalfOf string) (string, bool) {
	has := func(s, kind string) bool { return strings.HasPrefix(s, kind) && len(s) > len(kind) }
	switch {
	case has(requestedBy, "bot:") && has(onBehalfOf, "person:"):
		return onBehalfOf, true
	case has(requestedBy, "bot:") && onBehalfOf == "":
		return requestedBy, true
	case has(requestedBy, "person:") && (onBehalfOf == "" || onBehalfOf == requestedBy):
		return requestedBy, true
	}
	return "", false
}
