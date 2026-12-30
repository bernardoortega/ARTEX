package agent

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
)

func TestRawJSONMemberEvidencePreservesExactMember(t *testing.T) {
	output := `<<<UNTRUSTED_OUTPUT abc>>>>
{"status":200, "status_line": "HTTP/1.1 200 OK", "exchange_id":"1798542168-0001","body":"html"}
`
	for _, member := range []string{"status_line", "exchange_id"} {
		got := rawJSONMemberEvidence(output, member)
		if got == "" {
			t.Fatalf("rawJSONMemberEvidence(%q) returned empty", member)
		}
		if !strings.Contains(output, got) {
			t.Fatalf("evidence %q is not an exact substring of output", got)
		}
		if len([]rune(got)) < 12 {
			t.Fatalf("evidence %q is shorter than the provenance minimum", got)
		}
	}
}

func TestRawJSONMemberEvidenceRejectsMissingOrShortMember(t *testing.T) {
	if got := rawJSONMemberEvidence(`{"status":200}`, "missing"); got != "" {
		t.Fatalf("missing member evidence = %q, want empty", got)
	}
	if got := rawJSONMemberEvidence(`{"id":"x"}`, "id"); got != "" {
		t.Fatalf("short member evidence = %q, want empty", got)
	}
}

func TestFirstJSONObjectExtractsWrappedToolOutput(t *testing.T) {
	got := string(firstJSONObject(`<<<UNTRUSTED_OUTPUT abc>>>>
{"status":200,"body":"<div>{inside}</div>"}
`))
	want := `{"status":200,"body":"<div>{inside}</div>"}`
	if got != want {
		t.Fatalf("firstJSONObject() = %q, want %q", got, want)
	}
}

func TestFirstJSONObjectRejectsMissingObject(t *testing.T) {
	if got := firstJSONObject("no JSON here"); got != nil {
		t.Fatalf("firstJSONObject() = %q, want nil", got)
	}
}

func TestParseRawHTTPRecoveryRequestAcceptsOnlySimpleGETOrHEAD(t *testing.T) {
	valid := `{"method":"GET","url":"http://juice-shop:3000/"}`
	method, parsed, ok := parseRawHTTPRecoveryRequest(valid)
	if !ok || method != "GET" || parsed.String() != "http://juice-shop:3000/" {
		t.Fatalf("valid GET parsed as method=%q url=%v ok=%v", method, parsed, ok)
	}
	method, parsed, ok = parseRawHTTPRecoveryRequest(`{"method":"HEAD","url":"https://example.test/path"}`)
	if !ok || method != "HEAD" || parsed == nil {
		t.Fatalf("valid HEAD parsed as method=%q url=%v ok=%v", method, parsed, ok)
	}

	rejected := []string{
		`{"method":"POST","url":"http://juice-shop:3000/"}`,
		`{"method":"GET","url":"http://juice-shop:3000/","body":"x"}`,
		`{"method":"GET","url":"http://juice-shop:3000/","headers":{"Authorization":"x"}}`,
		`{"method":"GET","url":"http://juice-shop:3000/","raw_wire":true}`,
		`{"method":"GET","url":"http://juice-shop:3000/","requests":[{"method":"GET","url":"http://juice-shop:3000/"}]}`,
		`{"method":"GET","url":"ftp://juice-shop:3000/"}`,
		`{"method":"GET","url":"http://user:pass@juice-shop:3000/"}`,
		`{"method":"GET","url":""}`,
		`not-json`,
	}
	for _, input := range rejected {
		t.Run(fmt.Sprintf("reject_%d", len(input)), func(t *testing.T) {
			if method, parsed, ok := parseRawHTTPRecoveryRequest(input); ok {
				t.Fatalf("accepted unsafe request: method=%q url=%v input=%s", method, parsed, input)
			}
		})
	}
}

func TestParseRawHTTPRecoveryResultRequiresCompleteRecordedExchange(t *testing.T) {
	valid := `<<<UNTRUSTED_OUTPUT abc>>>>
{"status":200, "status_line": "HTTP/1.1 200 OK", "truncated":false, "exchange_id":"1798542168-0001","body":"<html>{ok}</html>"}
`
	result, evidence, ok := parseRawHTTPRecoveryResult(valid)
	if !ok || result.Status != 200 || result.ExchangeID != "1798542168-0001" {
		t.Fatalf("valid result parsed as %+v evidence=%q ok=%v", result, evidence, ok)
	}
	if !strings.Contains(evidence, "\n") ||
		!strings.Contains(valid, strings.Split(evidence, "\n")[0]) ||
		!strings.Contains(valid, strings.Split(evidence, "\n")[1]) {
		t.Fatalf("evidence does not quote both exact JSON members: %q", evidence)
	}

	rejected := []string{
		`{"status":200,"status_line":"HTTP/1.1 200 OK","truncated":true,"exchange_id":"x"}`,
		`{"status":200,"status_line":"HTTP/1.1 200 OK","truncated":false}`,
		`{"status":200,"status_line":"HTTP/1.1 200 OK","truncated":false,"exchange_id":"x","recording_error":"disk error"}`,
		`{"status":200,"status_line":"HTTP/1.1 200 OK","truncated":false,"exchange_id":"x","error":"timeout"}`,
		`{"status":0,"status_line":"HTTP/1.1 200 OK","truncated":false,"exchange_id":"x"}`,
		`{"status":200,"truncated":false,"exchange_id":"x"}`,
		`{"status":200,"status_line":"HTTP/1.1 200 OK","exchange_id":"x"}`,
		`no JSON`,
	}
	for i, input := range rejected {
		t.Run(fmt.Sprintf("reject_%d", i), func(t *testing.T) {
			if result, evidence, ok := parseRawHTTPRecoveryResult(input); ok {
				t.Fatalf("accepted invalid result: %+v evidence=%q", result, evidence)
			}
		})
	}
}

func TestMatchesRawHTTPRecoveryRequest(t *testing.T) {
	for i, tc := range []struct {
		method, target, head string
		want                 bool
	}{
		{"GET", "http://juice-shop:3000/", "GET / HTTP/1.1\r\nHost: juice-shop:3000\r\n\r\n", true},
		{"HEAD", "https://example.test/a?q=1", "HEAD /a?q=1 HTTP/1.1\nHost: example.test\n\n", true},
		{"GET", "http://juice-shop:3000/", "HEAD / HTTP/1.1\nHost: juice-shop:3000\n\n", false},
		{"GET", "http://juice-shop:3000/", "GET /other HTTP/1.1\nHost: juice-shop:3000\n\n", false},
		{"GET", "http://juice-shop:3000/", "GET / HTTP/1.1\nHost: other:3000\n\n", false},
		{"GET", "http://juice-shop:3000/", "GET / HTTP/1.1\nHost: juice-shop:3000\nHost: juice-shop:3000\n\n", false},
		{"GET", "http://juice-shop:3000/", "GET / HTTP/1.1\nAccept: */*\n\n", false},
		{"GET", "http://juice-shop:3000/", "GET / HTTP/1.1\nHost: juice-shop:3000\nContent-Length: 1\n\n", false},
		{"GET", "http://juice-shop:3000/", "GET / HTTP/1.1\nHost: juice-shop:3000\nCookie: secret=x\n\n", false},
		{"GET", "http://juice-shop:3000/", "GET / HTTP/1.1\nHost: juice-shop:3000\n\nGET / HTTP/1.1", false},
	} {
		t.Run(fmt.Sprintf("%s_%d", tc.method, i), func(t *testing.T) {
			u, err := url.Parse(tc.target)
			if err != nil {
				t.Fatal(err)
			}
			if got := matchesRawHTTPRecoveryRequest(tc.head, tc.method, u); got != tc.want {
				t.Fatalf("matches = %v, want %v for %q", got, tc.want, tc.head)
			}
		})
	}
}

func TestRawJSONMemberEvidenceRejectsSpoofingAndMalformedJSON(t *testing.T) {
	for _, input := range []string{
		`{"nested":{"status_line":"HTTP/1.1 200 OK"}}`,
		`{"body":"\\\"status_line\\\":\\\"HTTP/1.1 200 OK\\\""}`,
		`{"status_line":"HTTP/1.1 200 OK","status_line":"HTTP/1.1 201 Created"}`,
		`{"status_line":"HTTP/1.1 200 OK","Status_Line":"HTTP/1.1 201 Created"}`,
		`{"status_line":"HTTP/1.1 200 OK}`,
		`{"status_line":"HTTP/1.1 200 OK"} {"status_line":"HTTP/1.1 201 Created"}`,
	} {
		if got := rawJSONMemberEvidence(input, "status_line"); got != "" {
			t.Fatalf("accepted spoofed evidence %q from %s", got, input)
		}
	}
	input := `prefix
{"status_line" : "HTTP/1.1 200 OK", "body":"{escaped}"}
`
	if got, want := rawJSONMemberEvidence(input, "status_line"), `"status_line" : "HTTP/1.1 200 OK"`; got != want {
		t.Fatalf("evidence = %q, want %q", got, want)
	}
}

func TestParseRawHTTPRecoveryRequestRejectsWhitespaceBodyAndFragment(t *testing.T) {
	for _, input := range []string{
		`{"method":"GET","url":"http://juice-shop:3000/","body":" "}`,
		`{"method":"GET","url":"http://juice-shop:3000/#fragment"}`,
	} {
		if _, _, ok := parseRawHTTPRecoveryRequest(input); ok {
			t.Fatalf("accepted %s", input)
		}
	}
}
