package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/openctemio/sdk-go/pkg/sensorkit"
)

// The health check of an image runs before any setting is read: without a
// report it says why it cannot tell, on one line, and is never healthy. A
// liveness probe does not restart the sensor for that.
func TestHealthCommandWithoutAReport(t *testing.T) {
	t.Setenv("SENSOR_STATE_DIR", t.TempDir())
	var out, errw bytes.Buffer
	if code := sensorkit.HealthCommand(nil, &out, &errw, binName); code != 1 || !strings.HasPrefix(out.String(), "cannot tell: ") || errw.Len() != 0 {
		t.Fatalf("exit %d: %s%s", code, out.String(), errw.String())
	}
	if code := sensorkit.HealthCommand([]string{"--live"}, &out, &errw, binName); code != 0 {
		t.Fatalf("--live: exit %d: %s%s", code, out.String(), errw.String())
	}
	var help bytes.Buffer
	mainUsage(&help)
	if !strings.Contains(help.String(), binName+" health") {
		t.Fatal("-help does not name the health command")
	}
}
