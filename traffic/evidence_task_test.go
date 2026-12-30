package traffic

import (
	"context"
	"io"
	"testing"
)

func TestReadEvidenceForTaskOwnership(t *testing.T) {
	tr, _ := openTraffic(t)
	ctx := context.Background()

	record := func(taskID, toolUseID, path string, incomplete bool) string {
		t.Helper()

		id, err := tr.RecordWireExchange(WireExchange{
			TaskID:    taskID,
			ToolUseID: toolUseID,
			Method:    "GET",
			URL:       "http://app.example/" + path,
			RequestHead: []byte(
				"GET /" + path + " HTTP/1.1\r\n" +
					"Host: app.example\r\n\r\n",
			),
			ResponseHead: []byte(
				"HTTP/1.1 200 OK\r\n" +
					"Content-Length: 2\r\n\r\n",
			),
			ResponseBody: []byte("ok"),
			Incomplete:   incomplete,
		})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}

	owned := record("42", "owned-tool-use", "owned", false)
	foreign := record("99", "foreign-tool-use", "foreign", false)
	unowned := record("", "unowned-tool-use", "unowned", false)
	incomplete := record("42", "incomplete-tool-use", "incomplete", true)

	tests := []struct {
		name    string
		taskID  int64
		id      string
		wantErr bool
	}{
		{"own complete exchange", 42, owned, false},
		{"foreign exchange", 42, foreign, true},
		{"unowned exchange", 42, unowned, true},
		{"incomplete exchange", 42, incomplete, true},
		{"nonexistent exchange", 42, "missing-exchange", true},
		{"invalid task ID", 0, owned, true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var got []EvidenceExchange

			err := tr.ReadEvidenceForTask(
				ctx,
				tc.taskID,
				[]string{tc.id},
				func(e EvidenceExchange) error {
					got = append(got, e)
					return nil
				},
			)

			if (err != nil) != tc.wantErr {
				t.Fatalf(
					"error = %v, wantErr = %v",
					err, tc.wantErr,
				)
			}

			if tc.wantErr {
				if len(got) != 0 {
					t.Fatalf(
						"rejected read invoked callback %d times",
						len(got),
					)
				}
				return
			}

			if len(got) != 1 {
				t.Fatalf(
					"got %d exchanges, want 1",
					len(got),
				)
			}

			if got[0].ID != tc.id {
				t.Fatalf(
					"got ID %q, want %q",
					got[0].ID, tc.id,
				)
			}

			if got[0].Method != "GET" || got[0].Status != 200 {
				t.Fatalf(
					"unexpected evidence: method=%q status=%d",
					got[0].Method, got[0].Status,
				)
			}

			if got[0].ToolUseID != "owned-tool-use" {
				t.Fatalf(
					"tool_use_id = %q, want %q",
					got[0].ToolUseID, "owned-tool-use",
				)
			}

			body, err := io.ReadAll(got[0].Response)
			if err != nil {
				t.Fatalf("read response: %v", err)
			}

			if string(body) != "ok" {
				t.Fatalf("response = %q, want %q", body, "ok")
			}
		})
	}
}

// TestReadEvidenceForTaskOrUnowned verifies the operator-authorized
// manual evidence path. It must accept complete task-owned or unowned
// exchanges without permitting cross-task or incomplete evidence.
func TestReadEvidenceForTaskOrUnowned(t *testing.T) {
	tr, _ := openTraffic(t)
	ctx := context.Background()

	record := func(
		taskID, toolUseID, path string,
		incomplete bool,
	) string {
		t.Helper()

		id, err := tr.RecordWireExchange(WireExchange{
			TaskID:    taskID,
			ToolUseID: toolUseID,
			Method:    "GET",
			URL:       "http://app.example/" + path,
			RequestHead: []byte(
				"GET /" + path + " HTTP/1.1\r\n" +
					"Host: app.example\r\n\r\n",
			),
			ResponseHead: []byte(
				"HTTP/1.1 200 OK\r\n" +
					"Content-Length: 2\r\n\r\n",
			),
			ResponseBody: []byte("ok"),
			Incomplete:   incomplete,
		})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}

	owned := record("42", "owned-tool-use", "owned", false)
	foreign := record("99", "foreign-tool-use", "foreign", false)
	unowned := record("", "unowned-tool-use", "unowned", false)
	incomplete := record("42", "incomplete-tool-use", "incomplete", true)
	incompleteUnowned := record(
		"", "incomplete-unowned", "incomplete-unowned", true,
	)

	tests := []struct {
		name        string
		taskID      int64
		ids         []string
		wantToolIDs []string
		wantErr     bool
	}{
		{
			name:        "own complete exchange",
			taskID:      42,
			ids:         []string{owned},
			wantToolIDs: []string{"owned-tool-use"},
		},
		{
			name:        "unowned complete exchange",
			taskID:      42,
			ids:         []string{unowned},
			wantToolIDs: []string{"unowned-tool-use"},
		},
		{
			name:        "own and unowned exchanges together",
			taskID:      42,
			ids:         []string{owned, unowned},
			wantToolIDs: []string{"owned-tool-use", "unowned-tool-use"},
		},
		{
			name:    "foreign exchange rejected",
			taskID:  42,
			ids:     []string{foreign},
			wantErr: true,
		},
		{
			name:    "incomplete owned exchange rejected",
			taskID:  42,
			ids:     []string{incomplete},
			wantErr: true,
		},
		{
			name:    "incomplete unowned exchange rejected",
			taskID:  42,
			ids:     []string{incompleteUnowned},
			wantErr: true,
		},
		{
			name:    "missing exchange rejected",
			taskID:  42,
			ids:     []string{"missing-exchange"},
			wantErr: true,
		},
		{
			name:        "unassigned finding accepts unowned exchange",
			taskID:      0,
			ids:         []string{unowned},
			wantToolIDs: []string{"unowned-tool-use"},
		},
		{
			name:    "unassigned finding rejects owned exchange",
			taskID:  0,
			ids:     []string{owned},
			wantErr: true,
		},
		{
			name:    "unassigned finding rejects foreign exchange",
			taskID:  0,
			ids:     []string{foreign},
			wantErr: true,
		},
		{
			name:    "negative task ID rejected",
			taskID:  -1,
			ids:     []string{unowned},
			wantErr: true,
		},
		{
			name:    "mixed owned and foreign evidence rejected",
			taskID:  42,
			ids:     []string{owned, foreign},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var got []string

			err := tr.ReadEvidenceForTaskOrUnowned(
				ctx,
				tc.taskID,
				tc.ids,
				func(e EvidenceExchange) error {
					body, err := io.ReadAll(e.Response)
					if err != nil {
						return err
					}

					if string(body) != "ok" {
						t.Errorf(
							"response = %q, want %q",
							body, "ok",
						)
					}

					got = append(got, e.ToolUseID)
					return nil
				},
			)

			if (err != nil) != tc.wantErr {
				t.Fatalf(
					"error = %v, wantErr = %v",
					err, tc.wantErr,
				)
			}

			if tc.wantErr {
				// The reader may process an earlier authorized exchange
				// before encountering a later rejected exchange.
				// Store.prepare discards all prepared evidence on error.
				return
			}

			if len(got) != len(tc.wantToolIDs) {
				t.Fatalf(
					"got %d exchanges, want %d",
					len(got), len(tc.wantToolIDs),
				)
			}

			// Do not depend on database result ordering.
			counts := make(map[string]int)
			for _, id := range got {
				counts[id]++
			}

			for _, want := range tc.wantToolIDs {
				if counts[want] != 1 {
					t.Fatalf(
						"tool_use_id %q count = %d, want 1; got %v",
						want, counts[want], got,
					)
				}
			}
		})
	}
}
