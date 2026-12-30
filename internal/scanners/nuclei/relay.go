package nuclei

import "strings"

// What of nuclei leaves a confined task. Its only way out is the forwarder's
// relay, which nuclei gets as an HTTP proxy (-proxy): nuclei sends web
// requests through it, and dials for every other template type itself, which
// a confined task cannot. nuclei then says "port closed or filtered", as for
// a target that refused, so the type decides and never the error. A type not
// listed here counts as one that cannot leave.
//
// TestRealNucleiSendsOnlyWebChecksThroughTheRelay holds this against the real
// binary.
var relayTypes = map[string]bool{"http": true, "headless": true}

// relayTakes reports whether requests of a template type reach the relay.
func relayTakes(templateType string) bool { return relayTypes[strings.ToLower(templateType)] }

// notSendable is the type of the first request in results that a confined
// task cannot send, or "".
func notSendable(results []statusResult) string {
	for _, r := range results {
		if !relayTakes(r.Type) {
			if r.Type == "" {
				return "an unknown protocol"
			}
			return r.Type
		}
	}
	return ""
}
