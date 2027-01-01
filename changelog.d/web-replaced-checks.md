### Added: target-only versions of five web checks

- Web scans of the sensor's own template set run the sensor's own versions of
  CVE-2025-29927, CVE-2025-49596, CVE-2025-54125, CVE-2026-4257 and
  mcp-inspector-detect. They ask only the target. Findings carry the same ids
  as before, and excluding one of these ids also excludes the sensor's version.
- The CVE-2025-49596 version reports the affected version of MCP Inspector; it
  runs nothing on the target.
