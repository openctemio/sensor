package httpx

// probeFlags are the httpx flags that name a probe: each asks something of
// the target or reads something from its answer. They are the ids the job's
// run log lists for an httpx task; every task probes the port for HTTP.
var probeFlags = map[string]string{
	"-probe":          "http-probe",
	"-status-code":    "status-code",
	"-content-length": "content-length",
	"-title":          "title",
	"-web-server":     "web-server",
	"-tech-detect":    "tech-detect",
	"-cdn":            "cdn",
	"-irh":            "response-headers",
	"-favicon":        "favicon",
	"-jarm":           "jarm",
	"-asn":            "asn",
	"-ip":             "ip",
	"-tls-probe":      "tls-probe",
	"-tls-grab":       "tls-grab",
	"-irr":            "web-content",
}

// Checks lists the probes this scanner runs, for the job's run log. It
// reads them off the command line the scanner builds, so the list cannot
// say more or less than what httpx is asked to do.
func (s *Scanner) Checks() []string {
	// Without the free-text values: a header or a filter that looks like a
	// flag is no probe.
	cp := *s
	cp.Headers, cp.Ports, cp.Method, cp.MatchString, cp.FilterString, cp.OutputFile = nil, "", "", "", "", ""
	out := []string{}
	for _, a := range cp.buildArgs("", nil) {
		if id, ok := probeFlags[a]; ok {
			out = append(out, id)
		}
	}
	return out
}
