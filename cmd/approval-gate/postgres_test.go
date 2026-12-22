//go:build integration

package main

import (
	"maps"
	"os"
	"slices"
	"testing"

	"github.com/bot-loop/bot-approval/internal/pgtest"
	"github.com/bot-loop/bot-approval/internal/service"
)

func TestMain(m *testing.M) {
	os.Exit(pgtest.Run(m))
}

// 같은 DB를 보는 실행 파일 둘에 마지막 승인 클릭을 동시에 보내도 승인 문서는 하나다.
func TestPostgres_ProposeApproveSign(t *testing.T) {
	h := newHarness(t)
	delete(h.env, "APPROVAL_SQLITE_PATH")
	h.env["APPROVAL_STORE"] = "postgres"
	h.env["APPROVAL_DATABASE_URL_ENV"] = "TEST_DATABASE_URL"
	h.env["TEST_DATABASE_URL"] = pgtest.NewDB(t)
	other := maps.Clone(h.env)
	other["APPROVAL_OUTBOX_DIR"] = newOutbox(t)

	a, b := h.start(h.env), h.start(other)
	code, body := a.propose()
	if code != 201 {
		t.Fatalf("접수 %d %s\n%s", code, body, a.log)
	}
	value := buttonValue(t, body)
	code, got := b.approve(alice, value)
	want(t, code, got, 200, `{"outcome":"recorded","code":"","approvals":1,"required":2}`)

	bodies := []string{h.approveBody(bob, value), h.approveBody(dave, value)}
	results := make(chan string, 2)
	for i, p := range []*process{a, b} {
		go func() {
			_, got, err := p.send(service.CallerRuntime, "/v1/interactions", bodies[i])
			if err != nil {
				got = err.Error()
			}
			results <- got
		}()
	}
	outcomes := []string{<-results, <-results}
	slices.Sort(outcomes)
	wantOutcomes := []string{
		`{"outcome":"refused","code":"already_executed","approvals":2,"required":2}`,
		`{"outcome":"signed","code":"","approvals":2,"required":2}`,
	}
	// 진 쪽이 게이트의 첫 읽기에서 걸리는지 저장소에서 걸리는지에 따라 approvals가 다를 수 있다.
	lost := `{"outcome":"refused","code":"already_executed","approvals":1,"required":2}`
	if outcomes[0] == lost {
		outcomes[0] = wantOutcomes[0]
	}
	if !slices.Equal(outcomes, wantOutcomes) {
		t.Fatalf("결과 %v\n%s\n%s", outcomes, a.log, b.log)
	}
	docs := append(documents(t, h.outbox), documents(t, other["APPROVAL_OUTBOX_DIR"])...)
	if len(docs) != 1 {
		t.Fatalf("문서 %d개", len(docs))
	}
	h.verify(docs[0])
	a.stop()
	b.stop()
}
