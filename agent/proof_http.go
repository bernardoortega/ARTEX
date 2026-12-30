package agent

import (
	"encoding/json"
	"regexp"

	"github.com/Autumn-27/artex/db"
)

var httpClaimPattern = regexp.MustCompile(
	`(?i)\b(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)[ \t]+/[A-Za-z0-9]|(^|[^A-Za-z0-9_-])HTTP(S)?\b|https?://|(^|[^A-Za-z0-9_])/[A-Za-z0-9]|\b(authentication|authorization|access control|bypass|endpoint|web application)\b`,
)

// requiresStructuredHTTPProof identifies claims for which ordinary
// activity provenance or traffic existence is insufficient.
//
// Explicit HTTP proof metadata always triggers this check, regardless
// of the natural-language wording of the goal or evidence.
//
// Until structured request-to-claim verification is implemented,
// proveGoal must refuse these claims rather than accept weaker evidence.
func requiresStructuredHTTPProof(n *db.Node) bool {
	if n == nil {
		return false
	}

	var p map[string]any
	if err := json.Unmarshal(n.Payload, &p); err != nil {
		// Malformed evidence payloads fail closed.
		return true
	}

	// Explicit HTTP proof metadata must never bypass the HTTP proof gate
	// merely because the goal or evidence uses generic wording.
	for _, key := range []string{
		"proof_requirements",
		"traffic_ids",
		"traffic_refs",
		"source_traffic_id",
	} {
		if _, exists := p[key]; exists {
			return true
		}
	}

	// Also identify HTTP and web-security claims expressed in text.
	for _, key := range []string{
		"text",
		"summary",
		"title",
		"description",
		"evidence",
	} {
		if s, ok := p[key].(string); ok &&
			httpClaimPattern.MatchString(s) {
			return true
		}
	}

	return false
}
