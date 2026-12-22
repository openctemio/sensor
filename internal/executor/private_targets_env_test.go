package executor

import "testing"

// SENSOR_ALLOW_PRIVATE_TARGETS is the one environment switch for private
// scan targets; the removed names never widen it (main refuses to start
// while one is set).
func TestPrivateTargetsFromTheEnvironment(t *testing.T) {
	cases := []struct {
		name, key, value string
		want             bool
	}{
		{"unset", "SENSOR_ALLOW_PRIVATE_TARGETS", "", false},
		{"the one name", "SENSOR_ALLOW_PRIVATE_TARGETS", "1", true},
		{"removed name does not widen", "AGENT_ALLOW_PRIVATE_TARGETS", "1", false},
		{"SDK name does not widen", "OPENCTEM_SDK_ALLOW_PRIVATE_TARGETS", "1", false},
		{"egress switch does not widen", "OPENCTEM_SDK_HTTPSEC_ALLOW_PRIVATE", "1", false},
		{"only 1 enables", "SENSOR_ALLOW_PRIVATE_TARGETS", "true", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(tc.key, tc.value)
			if got := validateScannerTarget("http://10.0.0.5/") == nil; got != tc.want {
				t.Fatalf("private target allowed = %v, want %v", got, tc.want)
			}
		})
	}
}

// The host's owner turns private targets on and off while the sensor runs:
// the policy made at start asks again at every check.
func TestThePolicyMadeAtStartFollowsTheHostSwitch(t *testing.T) {
	const private = "http://10.0.0.5/"
	p := ScanTargetPolicy(nil)
	for _, allowed := range []bool{false, true, false} {
		hostPrivateTargets(t, allowed)
		if got := p.ValidateNetworkTarget(t.Context(), private) == nil; got != allowed {
			t.Fatalf("switch %v: private target allowed = %v", allowed, got)
		}
		if p.ValidateNetworkTarget(t.Context(), "http://169.254.169.254/") == nil {
			t.Fatalf("switch %v: the metadata address must stay refused", allowed)
		}
	}
}
