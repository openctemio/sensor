package httpx

import (
	"slices"
	"testing"
)

func TestChecksFollowTheConfiguredProbes(t *testing.T) {
	s := &Scanner{OutputJSON: true, StatusCode: true, Title: true, TLSGrab: true, Headers: []string{"-favicon"}}
	if got, want := s.Checks(), []string{"http-probe", "status-code", "title", "tls-grab"}; !slices.Equal(got, want) {
		t.Fatalf("checks %v, want %v", got, want)
	}
	s.TLSGrab = false
	if slices.Contains(s.Checks(), "tls-grab") {
		t.Fatal("a probe that is off is listed")
	}
	// JARM is not asked through a proxy, and then not listed.
	s.Jarm = true
	if !slices.Contains(s.Checks(), "jarm") {
		t.Fatalf("checks %v", s.Checks())
	}
	s.Proxy = "http://127.0.0.1:1"
	if slices.Contains(s.Checks(), "jarm") {
		t.Fatal("jarm listed for a run through a proxy")
	}
}
