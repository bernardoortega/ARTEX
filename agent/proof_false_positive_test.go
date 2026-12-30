package agent

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestProveGoalRejectsHTTPFactWithMismatchedRequest(t *testing.T) {
	store := guardTaskStore(t)

	intent := addGuardNode(t, store, db.KindIntent, map[string]any{
		"text": "inspect public HTTP responses",
	}, "running")

	_, err := store.AppendActivity(db.Activity{
		NodeID:    &intent,
		Worker:    "worker-1",
		Kind:      "tool_use",
		Tool:      "Bash",
		ToolUseID: "http-proof-mismatch-1",
		Detail:    `{"command":"curl -sSI http://target.example.test/"}`,
	})
	if err != nil {
		t.Fatal(err)
	}

	_, err = store.AppendActivity(db.Activity{
		NodeID:    &intent,
		Worker:    "worker-1",
		Kind:      "tool_result",
		Tool:      "Bash",
		ToolUseID: "http-proof-mismatch-1",
		Detail:    "HTTP/1.1 403 Forbidden\nContent-Type: text/plain; charset=utf-8",
	})
	if err != nil {
		t.Fatal(err)
	}

	goal := addGuardNode(t, store, db.KindGoal, map[string]any{
		"text": "verify whether GET /api/products/ requires authentication",
	}, "open")

	worker := NewToolSet(store, "worker-1")
	worker.SetOwnerNode(intent)

	input, err := json.Marshal(map[string]any{
		"summary":    "GET /api/products/ returned 403 Forbidden",
		"evidence":   "HTTP/1.1 403 Forbidden\nContent-Type: text/plain; charset=utf-8",
		"source":     "tool_output",
		"confidence": "observed",
	})
	if err != nil {
		t.Fatal(err)
	}

	recorded := callGuardTool(t, worker.recordFact(), string(input)).Flatten()

	if !strings.HasPrefix(recorded, "fact recorded: ") {
		t.Fatalf("record_fact: %s", recorded)
	}

	factID, err := strconv.ParseInt(
		strings.TrimPrefix(recorded, "fact recorded: "),
		10,
		64,
	)
	if err != nil {
		t.Fatal(err)
	}

	proofInput, err := json.Marshal(map[string]any{
		"goal_id":     goal,
		"evidence_id": factID,
		"reason":      "GET /api/products/ returned 403 without credentials",
	})
	if err != nil {
		t.Fatal(err)
	}

	result := callGuardTool(t, worker.proveGoal(), string(proofInput))

	if !result.IsError {
		t.Fatalf(
			"SECURITY REGRESSION: HEAD / output incorrectly proved GET /api/products/: %s",
			result.Flatten(),
		)
	}

	if state := nodeState(t, store, goal); state != "open" {
		t.Fatalf("mismatched HTTP evidence changed goal state to %q", state)
	}
}

func TestProveGoalRejectsFindingIrrelevantToGoal(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })

	task, err := d.CreateTaskWithOptions(
		"proof relevance regression",
		"verify unrelated findings cannot satisfy goals",
		db.TaskCreateOptions{},
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	store := d.Exploration(task.ExplorationID)

	const target = "https://app.example.test/"
	const trafficID = "irrelevant-proof-exchange"

	assetID := seedFindingAsset(t, d, task, target)

	finding := seedProvenFinding(
		t,
		d,
		task,
		trafficID,
		target,
		[]int64{assetID},
	)

	goal := addGuardNode(t, store, db.KindGoal, map[string]any{
		"text": "prove an authentication bypass on the protected admin panel",
	}, "open")

	planner := NewToolSet(store, "planner")

	planner.SetTrafficProofChecker(
		func(_ context.Context, id string) (bool, error) {
			return id == trafficID, nil
		},
	)

	input, err := json.Marshal(map[string]any{
		"goal_id":     goal,
		"evidence_id": finding.NodeID,
		"reason":      "the homepage responded successfully",
	})
	if err != nil {
		t.Fatal(err)
	}

	result := callGuardTool(t, planner.proveGoal(), string(input))

	if !result.IsError {
		t.Fatalf(
			"SECURITY REGRESSION: unrelated homepage finding incorrectly proved authentication bypass: %s",
			result.Flatten(),
		)
	}

	if state := nodeState(t, store, goal); state != "open" {
		t.Fatalf("irrelevant finding changed goal state to %q", state)
	}
}

func TestRequiresStructuredHTTPProofDetectsMetadata(t *testing.T) {
	tests := []struct {
		name    string
		payload string
		want    bool
	}{
		{
			name: "generic goal with HTTP requirements",
			payload: `{
				"text": "confirm service behavior",
				"proof_requirements": {
					"protocol": "http",
					"host": "app.example.test",
					"path": "/admin",
					"method": "GET",
					"actor": "anonymous"
				}
			}`,
			want: true,
		},
		{
			name:    "generic fact with traffic IDs",
			payload: `{"summary":"service responded successfully","traffic_ids":["exchange-123"]}`,
			want:    true,
		},
		{
			name:    "finding with traffic references",
			payload: `{"summary":"service is available","traffic_refs":[{"id":"exchange-123"}]}`,
			want:    true,
		},
		{
			name:    "legacy source traffic ID",
			payload: `{"summary":"service is available","source_traffic_id":"exchange-123"}`,
			want:    true,
		},
		{
			name:    "ordinary generic fact",
			payload: `{"summary":"database service is available"}`,
			want:    false,
		},
		{
			name:    "textual HTTP claim",
			payload: `{"summary":"GET /admin returned 403"}`,
			want:    true,
		},
		{
			name:    "malformed payload",
			payload: `{"summary":`,
			want:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			node := &db.Node{
				Payload: []byte(tt.payload),
			}

			if got := requiresStructuredHTTPProof(node); got != tt.want {
				t.Fatalf(
					"requiresStructuredHTTPProof() = %v, want %v",
					got,
					tt.want,
				)
			}
		})
	}
}
