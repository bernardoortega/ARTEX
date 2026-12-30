package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

type rawHTTPRecoveryObservation struct {
	Method     string
	URL        string
	Status     int
	StatusLine string
	TrafficID  string
	Evidence   string
}

type rawHTTPRecoveryRequest struct {
	Method   string                     `json:"method"`
	URL      string                     `json:"url"`
	Headers  map[string]json.RawMessage `json:"headers"`
	Body     string                     `json:"body"`
	RawWire  bool                       `json:"raw_wire"`
	Requests []json.RawMessage          `json:"requests"`
}

type rawHTTPRecoveryResult struct {
	Status         int    `json:"status"`
	StatusLine     string `json:"status_line"`
	Truncated      *bool  `json:"truncated"`
	ExchangeID     string `json:"exchange_id"`
	RecordingError string `json:"recording_error"`
	Error          string `json:"error"`
}

// recoverNoWriteRawHTTPFact is a one-shot write-back recovery, not a worker
// retry. It is called only after an autonomous worker completed normally
// without persisting anything. It never performs network operations: the only
// exposed tool is record_fact, and its input is derived from one already
// captured, task-owned RawHTTP exchange.
func (w *Worker) recoverNoWriteRawHTTPFact(
	ctx context.Context,
	taskID int64,
	ts *db.ExplorationStore,
	intentID int64,
	tsx *ToolSet,
	emit func(db.Activity),
) {
	if ctx == nil || ctx.Err() != nil || taskID <= 0 || intentID <= 0 ||
		ts == nil || tsx == nil || w == nil || w.prov == nil {
		return
	}

	// Never append a second fact to an intent that already has one, including
	// facts from an earlier attempt of the same intent.
	yielded, err := ts.FactsYielded(intentID)
	if err != nil || len(yielded) != 0 {
		return
	}

	reader, ok := w.findingRecorder.(TaskTrafficEvidenceReader)
	if !ok {
		return
	}
	observation, ok := rawHTTPObservationForRecovery(ctx, ts, taskID, intentID, reader)
	if !ok || ctx.Err() != nil {
		return
	}

	factInput, err := json.Marshal(map[string]any{
		"facts": []map[string]any{{
			"summary": fmt.Sprintf("Confirmed %s request to %s returned %s.", observation.Method, observation.URL, observation.StatusLine),
			"detail": fmt.Sprintf("%s %s returned HTTP status %d (%s); the complete response was captured in task-owned traffic %s.",
				observation.Method, observation.URL, observation.Status, observation.StatusLine, observation.TrafficID),
			"evidence":    observation.Evidence,
			"confidence":  "observed",
			"source":      "tool_output",
			"traffic_ids": []string{observation.TrafficID},
		}},
	})
	if err != nil {
		return
	}

	// A short timeout bounds this recovery independently. No Bash, shell,
	// network, deferred, skill, search, or background-task tools are exposed.
	recoveryCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	opts := agentcore.Options{
		Provider:               w.prov,
		SystemPrompt:           []string{"You are performing a narrowly scoped ARTEX evidence write-back. You have exactly one prevalidated HTTP observation. Call record_fact exactly once with the supplied JSON input. Do not probe, browse, execute commands, infer additional facts, or call any other tool. If the input cannot be recorded, stop."},
		Tools:                  []actool.CoreTool{tsx.recordFact()},
		PermissionMode:         permission.ModeBypass,
		MaxTurns:               1,
		DisableBackgroundTasks: true,
	}
	prompt := "Record this single observed fact using record_fact. Use the JSON input exactly as supplied:\n" + string(factInput)
	if recoveryCtx.Err() != nil {
		return
	}
	_, _, _ = captureRun(recoveryCtx, opts, prompt, emit)
}

func rawHTTPObservationForRecovery(
	ctx context.Context,
	ts *db.ExplorationStore,
	taskID, intentID int64,
	reader TaskTrafficEvidenceReader,
) (rawHTTPRecoveryObservation, bool) {
	var zero rawHTTPRecoveryObservation
	if ctx == nil || ctx.Err() != nil || ts == nil || reader == nil || taskID <= 0 || intentID <= 0 {
		return zero, false
	}

	activities, _, err := ts.ActivityList(&intentID, 0, 1000)
	if err != nil || len(activities) >= 1000 {
		return zero, false
	}
	var uses, results []db.Activity
	for _, activity := range activities {
		if activity.Tool != "RawHTTP" {
			continue
		}
		switch activity.Kind {
		case "tool_use":
			uses = append(uses, activity)
		case "tool_result":
			results = append(results, activity)
		}
	}
	// Reject retries, sequences, missing results and ambiguous activity.
	if len(uses) != 1 || len(results) != 1 || uses[0].ToolUseID == "" ||
		results[0].IsError || results[0].ToolUseID != uses[0].ToolUseID {
		return zero, false
	}

	paired, err := ts.PairedToolUseForResult(results[0].ID)
	if err != nil || paired == nil || paired.ID != uses[0].ID ||
		paired.ToolUseID != uses[0].ToolUseID || paired.Tool != "RawHTTP" {
		return zero, false
	}

	method, parsedURL, ok := parseRawHTTPRecoveryRequest(paired.Detail)
	if !ok {
		return zero, false
	}

	detail, err := ts.ActivityDetail(results[0].ID)
	if err != nil || strings.TrimSpace(detail) == "" {
		return zero, false
	}
	result, evidence, ok := parseRawHTTPRecoveryResult(detail)
	if !ok {
		return zero, false
	}

	var captured traffic.EvidenceExchange
	calls := 0
	err = reader.ReadEvidenceForTask(ctx, taskID, []string{result.ExchangeID}, func(e traffic.EvidenceExchange) error {
		calls++
		captured = e
		return nil
	})
	if err != nil || calls != 1 ||
		captured.ID != result.ExchangeID ||
		captured.ToolUseID != paired.ToolUseID ||
		!strings.EqualFold(captured.Method, method) ||
		captured.URL != parsedURL.String() ||
		captured.Status != result.Status ||
		!matchesRawHTTPRecoveryRequest(captured.ReqHead, method, parsedURL) {
		return zero, false
	}

	// The persisted response head must agree with the tool result too. This
	// prevents a mismatched activity payload from borrowing another exchange.
	head := strings.TrimSpace(strings.SplitN(captured.RespHead, "\n", 2)[0])
	if head != result.StatusLine {
		return zero, false
	}

	return rawHTTPRecoveryObservation{
		Method: method, URL: captured.URL, Status: result.Status,
		StatusLine: result.StatusLine, TrafficID: result.ExchangeID,
		Evidence: evidence,
	}, true
}

func parseRawHTTPRecoveryRequest(detail string) (string, *url.URL, bool) {
	var request rawHTTPRecoveryRequest
	if err := json.Unmarshal([]byte(detail), &request); err != nil {
		return "", nil, false
	}
	method := strings.ToUpper(strings.TrimSpace(request.Method))
	if (method != "GET" && method != "HEAD") || strings.TrimSpace(request.URL) == "" ||
		request.RawWire || request.Body != "" ||
		len(request.Headers) != 0 || len(request.Requests) != 0 {
		return "", nil, false
	}
	parsedURL, err := url.Parse(strings.TrimSpace(request.URL))
	if err != nil || parsedURL.Host == "" || parsedURL.User != nil || parsedURL.Fragment != "" ||
		(parsedURL.Scheme != "http" && parsedURL.Scheme != "https") {
		return "", nil, false
	}
	return method, parsedURL, true
}

// matchesRawHTTPRecoveryRequest validates the persisted wire head, not ReqLen.
// ReqLen describes captured body bytes and may be zero for a complete GET.
func matchesRawHTTPRecoveryRequest(head, method string, target *url.URL) bool {
	if target == nil || head == "" || strings.Contains(head, "\x00") {
		return false
	}
	normalized := strings.ReplaceAll(head, "\r\n", "\n")
	if strings.Contains(normalized, "\r") {
		return false
	}
	lines := strings.Split(normalized, "\n")
	if len(lines) < 2 {
		return false
	}
	fields := strings.Split(lines[0], " ")
	if len(fields) != 3 || fields[0] != method ||
		fields[1] != target.RequestURI() || fields[2] != "HTTP/1.1" {
		return false
	}
	hosts := 0
	ended := false
	for _, line := range lines[1:] {
		if line == "" {
			ended = true
			continue
		}
		if ended || strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			return false
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok || name == "" || name != strings.TrimSpace(name) {
			return false
		}
		switch strings.ToLower(name) {
		case "host":
			hosts++
			if !strings.EqualFold(strings.TrimSpace(value), target.Host) {
				return false
			}
		case "authorization", "proxy-authorization", "cookie", "transfer-encoding", "upgrade":
			return false
		}
	}
	if hosts != 1 {
		return false
	}
	req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(normalized + "\n\n")))
	if err != nil {
		return false
	}
	defer req.Body.Close()
	return req.Method == method && req.RequestURI == target.RequestURI() &&
		strings.EqualFold(req.Host, target.Host) && req.ContentLength <= 0 &&
		len(req.TransferEncoding) == 0
}

func parseRawHTTPRecoveryResult(detail string) (rawHTTPRecoveryResult, string, bool) {
	var result rawHTTPRecoveryResult
	payload := firstJSONObject(detail)
	if len(payload) == 0 || json.Unmarshal(payload, &result) != nil ||
		result.Status < 100 || result.Status > 599 ||
		strings.TrimSpace(result.StatusLine) == "" ||
		result.Truncated == nil || *result.Truncated ||
		strings.TrimSpace(result.ExchangeID) == "" ||
		strings.TrimSpace(result.RecordingError) != "" ||
		strings.TrimSpace(result.Error) != "" {
		return rawHTTPRecoveryResult{}, "", false
	}
	statusEvidence := rawJSONMemberEvidence(detail, "status_line")
	exchangeEvidence := rawJSONMemberEvidence(detail, "exchange_id")
	if statusEvidence == "" || exchangeEvidence == "" {
		return rawHTTPRecoveryResult{}, "", false
	}
	return result, statusEvidence + "\n" + exchangeEvidence, true
}

// firstJSONObject extracts one complete object from a tool-output wrapper.
// Non-whitespace trailing content is rejected to avoid ambiguous provenance.
func firstJSONObject(text string) []byte {
	start := strings.IndexByte(text, '{')
	if start < 0 {
		return nil
	}
	dec := json.NewDecoder(strings.NewReader(text[start:]))
	var raw json.RawMessage
	if err := dec.Decode(&raw); err != nil || len(raw) == 0 || raw[0] != '{' {
		return nil
	}
	end := start + int(dec.InputOffset())
	if strings.TrimSpace(text[end:]) != "" {
		return nil
	}
	return []byte(text[start:end])
}

// rawJSONMemberEvidence returns the exact spelling of a unique top-level
// member in a valid JSON object. Nested members and duplicate keys fail closed.
func rawJSONMemberEvidence(text, member string) string {
	payload := firstJSONObject(text)
	if len(payload) == 0 {
		return ""
	}
	dec := json.NewDecoder(strings.NewReader(string(payload)))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return ""
	}
	seen := make(map[string]bool)
	var evidence string
	for dec.More() {
		start := int(dec.InputOffset())
		for start < len(payload) && (payload[start] == ',' || payload[start] == ' ' || payload[start] == '\t' || payload[start] == '\r' || payload[start] == '\n') {
			start++
		}
		tok, err := dec.Token()
		key, ok := tok.(string)
		canonical := strings.ToLower(key)
		if err != nil || !ok || seen[canonical] {
			return ""
		}
		seen[canonical] = true
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return ""
		}
		end := int(dec.InputOffset())
		if key == member {
			evidence = string(payload[start:end])
		}
	}
	if _, err := dec.Token(); err != nil || len([]rune(evidence)) < 12 {
		return ""
	}
	return evidence
}
