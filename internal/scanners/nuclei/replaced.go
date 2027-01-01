package nuclei

// Some public templates never run (offtarget.go). For a few of them the sensor
// carries its own check, which asks only the target. It is compiled in under
// an id of its own, since the public id stays excluded, and reported under the
// public id: a finding, a re-check and an exclusion keep naming the same thing.

import (
	"encoding/json"
)

// replacedChecks maps each of the sensor's own checks to the public id it
// stands in for.
var replacedChecks = map[string]string{
	"openctem-cve-2025-29927":       "CVE-2025-29927",
	"openctem-cve-2025-49596":       "CVE-2025-49596",
	"openctem-cve-2025-54125":       "CVE-2025-54125",
	"openctem-cve-2026-4257":        "CVE-2026-4257",
	"openctem-mcp-inspector-detect": "mcp-inspector-detect",
}

// publicCheckID is the id a check is reported under.
func publicCheckID(id string) string {
	if public, ok := replacedChecks[id]; ok {
		return public
	}
	return id
}

// ownCheckID is the sensor's own check for a public id.
func ownCheckID(public string) (string, bool) {
	for own, id := range replacedChecks {
		if id == public {
			return own, true
		}
	}
	return "", false
}

// replacementsOf are the sensor's own checks for the public ids among ids.
func replacementsOf(ids []string) []string {
	var out []string
	for _, id := range ids {
		if own, ok := ownCheckID(id); ok {
			out = append(out, own)
		}
	}
	return out
}

// reportPublicID renames a result line of the sensor's own check to the public
// id. It reports whether it did.
func reportPublicID(fields map[string]json.RawMessage) bool {
	var id string
	if json.Unmarshal(fields["template-id"], &id) != nil || publicCheckID(id) == id {
		return false
	}
	b, _ := json.Marshal(publicCheckID(id))
	fields["template-id"] = b
	return true
}
