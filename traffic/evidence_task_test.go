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
				t.Fatalf("error = %v, wantErr = %v", err, tc.wantErr)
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
				t.Fatalf("got %d exchanges, want 1", len(got))
			}
			if got[0].ID != tc.id {
				t.Fatalf("got ID %q, want %q", got[0].ID, tc.id)
			}
			if got[0].Method != "GET" || got[0].Status != 200 {
				t.Fatalf(
					"unexpected evidence: method=%q status=%d",
					got[0].Method,
					got[0].Status,
				)
			}
			if got[0].ToolUseID != "owned-tool-use" {
				t.Fatalf("tool_use_id = %q, want %q", got[0].ToolUseID, "owned-tool-use")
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
