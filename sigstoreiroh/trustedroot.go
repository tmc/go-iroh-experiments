package sigstoreiroh

import (
	"encoding/json"
	"fmt"
	"strings"
)

// RewriteTrustedRoot points a Sigstore trusted root at a local gateway: it
// replaces the baseUrl of the transparency log whose baseUrl names origin
// with base, and leaves every key, log id, and validity window untouched.
// A reader configured with the result verifies against the gateway exactly
// as it would against the origin, because nothing it trusts has changed.
//
// It reports an error if no log matches origin, so a typo cannot silently
// leave the reader pointed at the origin CDN.
func RewriteTrustedRoot(data []byte, origin, base string) ([]byte, error) {
	var root map[string]any
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("sigstoreiroh: parse trusted root: %w", err)
	}
	logs, _ := root["tlogs"].([]any)
	found := false
	for _, entry := range logs {
		log, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		url, _ := log["baseUrl"].(string)
		if !matchesOrigin(url, origin) {
			continue
		}
		log["baseUrl"] = strings.TrimSuffix(base, "/")
		found = true
	}
	if !found {
		return nil, fmt.Errorf("sigstoreiroh: trusted root has no log with origin %q", origin)
	}
	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("sigstoreiroh: encode trusted root: %w", err)
	}
	return append(out, '\n'), nil
}

// matchesOrigin reports whether a trusted root baseUrl names the log with
// the given checkpoint origin. The tlog-tiles spec says the origin should
// be the scheme-less URL prefix of the log, so the comparison drops the
// scheme and any trailing slash.
func matchesOrigin(url, origin string) bool {
	trim := func(s string) string {
		for _, scheme := range []string{"https://", "http://"} {
			s = strings.TrimPrefix(s, scheme)
		}
		return strings.TrimSuffix(s, "/")
	}
	return trim(url) == trim(origin)
}
