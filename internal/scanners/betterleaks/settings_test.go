package betterleaks

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/openctemio/sdk-go/pkg/core"
	"github.com/openctemio/sensor/internal/scanners/internal/isolate"
	"github.com/openctemio/sensor/internal/toolrun"
)

func TestWithSettings_History(t *testing.T) {
	sc, err := NewScanner().withSettings(resolveSettings(t, map[string]any{"history": true}))
	if err != nil {
		t.Fatal(err)
	}
	for want, s := range map[string]*Scanner{"git": sc, "dir": NewScanner()} {
		ctx, sp, cleanup, err := isolate.New(t.Context(), "betterleaks")
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()
		src, err := s.source(ctx, sp, t.TempDir())
		if err != nil || src.args[0] != want {
			t.Fatalf("args = %+v (%v), want %s", src, err, want)
		}
	}
}

func resolveSettings(t *testing.T, v map[string]any) *core.ToolSettings {
	t.Helper()
	ts, err := settingsSchema.Resolve(core.SettingsLayer{Source: core.SettingSourceScan, Values: v})
	if err != nil {
		t.Fatal(err)
	}
	return ts
}

// Settings resolved against another schema are refused, never guessed at;
// a scan without settings keeps the scanner.
func TestWithSettings_OtherSchemaRefused(t *testing.T) {
	other := core.MustParseSettingsSchema(`{"type":"object","x-octm-schema-version":1,"additionalProperties":false,"properties":{"x":{"type":"boolean","x-octm-scope":"scan"}}}`)
	ts, err := other.Resolve(core.SettingsLayer{Source: core.SettingSourceScan, Values: map[string]any{"x": true}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewScanner().withSettings(ts); err == nil || !strings.Contains(err.Error(), "resolved against schema") {
		t.Fatalf("err = %v", err)
	}
	s := NewScanner()
	if got, err := s.forScan(&core.ScanOptions{}); err != nil || got != s {
		t.Fatal("a scan without settings keeps the scanner")
	}
}

// SECURITY: a value that could become a flag never passes the schema.
func TestSettingsSchema_RefusesHostileValues(t *testing.T) {
	for _, v := range []map[string]any{{"history": "yes"}, {"history": 1}, {"depth": 3}} {
		if _, err := settingsSchema.Resolve(core.SettingsLayer{Source: core.SettingSourceScan, Values: v}); err == nil {
			t.Errorf("accepted %v", v)
		}
	}
}

// A capability job maps the standard param through the descriptor.
func TestCapabilityJobMapsParams(t *testing.T) {
	opts := &core.ScanOptions{Capability: "secrets.code@1", Params: map[string]json.RawMessage{"history": json.RawMessage(`true`)}}
	_, mapped, err := toolrun.ApplyJob(context.Background(), ToolManifest, settingsSchema, opts)
	if err != nil {
		t.Fatal(err)
	}
	sc, err := NewScanner().forScan(mapped)
	if err != nil {
		t.Fatal(err)
	}
	if !sc.History {
		t.Fatal("history not set")
	}
}
