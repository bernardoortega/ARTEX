package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/norma/llm"
)

type recoveryTestRecorder struct {
	owner    int64
	exchange traffic.EvidenceExchange
}

func (r *recoveryTestRecorder) Record(
	context.Context,
	db.RecordFindingInput,
	[]db.TrafficRef,
) (*db.RecordedFinding, error) {
	return nil, fmt.Errorf("unexpected finding write")
}

func (r *recoveryTestRecorder) ReadEvidenceForTask(
	ctx context.Context,
	taskID int64,
	ids []string,
	consume func(traffic.EvidenceExchange) error,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if taskID != r.owner {
		return fmt.Errorf("exchange belongs to another task")
	}
	if len(ids) != 1 || ids[0] != r.exchange.ID {
		return fmt.Errorf("unknown exchange")
	}
	return consume(r.exchange)
}

func recoveryIntegrationFixture(t *testing.T) (
	int64,
	int64,
	*db.ExplorationStore,
	*ToolSet,
	*recoveryTestRecorder,
) {
	t.Helper()

	ts := guardTaskStore(t)

	taskID, err := ts.TaskID()
	if err != nil {
		t.Fatal(err)
	}

	intentID := addGuardNode(
		t,
		ts,
		db.KindIntent,
		map[string]any{"text": "Observe the authorized HTTP endpoint"},
		"running",
	)

	const (
		toolID     = "recovery-rawhttp-1"
		exchangeID = "1798542168-0001"
		targetURL  = "http://juice-shop:3000/"
	)

	request := `{"method":"GET","url":"http://juice-shop:3000/"}`

	result := `<<<UNTRUSTED_OUTPUT recovery>>>>
{"status":200,"status_line":"HTTP/1.1 200 OK","truncated":false,"exchange_id":"1798542168-0001","body":"<html>fixture</html>"}
`

	for _, a := range []db.Activity{
		{
			NodeID:    &intentID,
			Worker:    "worker-1",
			Kind:      "tool_use",
			Tool:      "RawHTTP",
			ToolUseID: toolID,
			Detail:    request,
		},
		{
			NodeID:    &intentID,
			Worker:    "worker-1",
			Kind:      "tool_result",
			Tool:      "RawHTTP",
			ToolUseID: toolID,
			Detail:    result,
		},
	} {
		if _, err := ts.AppendActivity(a); err != nil {
			t.Fatal(err)
		}
	}

	recorder := &recoveryTestRecorder{
		owner: taskID,
		exchange: traffic.EvidenceExchange{
			ID:        exchangeID,
			URL:       targetURL,
			Method:    "GET",
			Status:    200,
			ToolUseID: toolID,
			ReqHead:   "GET / HTTP/1.1\r\nHost: juice-shop:3000\r\n\r\n",
			RespHead:  "HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n",
			RespLen:   20,
		},
	}

	tsx := NewToolSet(ts, "worker-1")
	tsx.SetFindingRecorder(recorder)
	tsx.SetTaskTrafficReader(recorder.ReadEvidenceForTask)
	tsx.SetTaskTrafficChecker(func(
		ctx context.Context,
		taskID int64,
		trafficID string,
	) (bool, error) {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		return taskID == recorder.owner &&
			trafficID == recorder.exchange.ID, nil
	})
	tsx.SetTaskID(taskID)
	tsx.SetOwnerNode(intentID)

	return taskID, intentID, ts, tsx, recorder
}

func recoveryScriptedProvider() *scriptedDecomposerProvider {
	input, _ := json.Marshal(map[string]any{
		"facts": []map[string]any{
			{
				"summary": "Confirmed GET request to http://juice-shop:3000/ returned HTTP/1.1 200 OK.",
				"detail":  "GET http://juice-shop:3000/ returned HTTP status 200 (HTTP/1.1 200 OK); the complete response was captured in task-owned traffic 1798542168-0001.",
				"evidence": `"status_line":"HTTP/1.1 200 OK"` + "\n" +
					`"exchange_id":"1798542168-0001"`,
				"confidence":  "observed",
				"source":      "tool_output",
				"traffic_ids": []string{"1798542168-0001"},
			},
		},
	})

	return &scriptedDecomposerProvider{
		turns: [][]llm.StreamEvent{
			toolCallTurn(
				"recovery-record-1",
				"record_fact",
				string(input),
			),
			plainTextTurn("Fact recorded."),
		},
	}
}

func TestRecoverNoWriteRawHTTPFactIntegration(t *testing.T) {
	taskID, intentID, ts, tsx, recorder := recoveryIntegrationFixture(t)

	prov := recoveryScriptedProvider()
	w := &Worker{prov: prov}
	w.SetFindingRecorder(recorder)

	var emitted []db.Activity
	var emitErr error

	emit := func(a db.Activity) {
		a.NodeID = &intentID
		a.Worker = "worker-1"
		emitted = append(emitted, a)

		if _, err := ts.AppendActivity(a); err != nil && emitErr == nil {
			emitErr = err
		}
	}

	w.recoverNoWriteRawHTTPFact(
		context.Background(),
		taskID,
		ts,
		intentID,
		tsx,
		emit,
	)

	if emitErr != nil {
		t.Fatalf("persist recovery activity: %v", emitErr)
	}

	facts, err := ts.FactsYielded(intentID)
	if err != nil {
		t.Fatal(err)
	}

	for _, a := range emitted {
		t.Logf(
			"activity kind=%s tool=%s error=%v detail=%s",
			a.Kind,
			a.Tool,
			a.IsError,
			a.Detail,
		)
	}

	if len(facts) != 1 {
		t.Fatalf(
			"expected exactly one recovered fact, got %d; provider calls=%d",
			len(facts),
			prov.calls(),
		)
	}

	fact, err := ts.GetNode(facts[0])
	if err != nil {
		t.Fatal(err)
	}

	if fact == nil {
		t.Fatal("recovered fact node is nil")
	}

	t.Logf("recovered fact payload: %s", fact.Payload)

	if !strings.Contains(
		string(fact.Payload),
		"1798542168-0001",
	) {
		t.Fatalf(
			"fact does not reference original exchange: %s",
			fact.Payload,
		)
	}

	if !strings.Contains(string(fact.Payload), "observed") {
		t.Fatalf(
			"fact does not have observed confidence: %s",
			fact.Payload,
		)
	}
}

func TestRecoverNoWriteRawHTTPFactRejectsForeignTask(t *testing.T) {
	taskID, intentID, ts, tsx, recorder := recoveryIntegrationFixture(t)

	// The evidence belongs to a different task.
	recorder.owner = taskID + 1

	prov := recoveryScriptedProvider()
	w := &Worker{prov: prov}
	w.SetFindingRecorder(recorder)

	w.recoverNoWriteRawHTTPFact(
		context.Background(),
		taskID,
		ts,
		intentID,
		tsx,
		nil,
	)

	facts, err := ts.FactsYielded(intentID)
	if err != nil {
		t.Fatal(err)
	}

	if len(facts) != 0 {
		t.Fatalf("foreign traffic produced %d facts", len(facts))
	}

	if prov.calls() != 0 {
		t.Fatalf(
			"provider called %d times for foreign traffic",
			prov.calls(),
		)
	}
}

func TestRecoverNoWriteRawHTTPFactCancelled(t *testing.T) {
	taskID, intentID, ts, tsx, recorder := recoveryIntegrationFixture(t)

	prov := recoveryScriptedProvider()
	w := &Worker{prov: prov}
	w.SetFindingRecorder(recorder)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	w.recoverNoWriteRawHTTPFact(
		ctx,
		taskID,
		ts,
		intentID,
		tsx,
		nil,
	)

	facts, err := ts.FactsYielded(intentID)
	if err != nil {
		t.Fatal(err)
	}

	if len(facts) != 0 {
		t.Fatalf(
			"cancelled recovery produced %d facts",
			len(facts),
		)
	}

	if prov.calls() != 0 {
		t.Fatalf(
			"provider called %d times after cancellation",
			prov.calls(),
		)
	}
}
