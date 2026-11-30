package importparse

import (
	"os"

	"github.com/openctemio/ctis/v2/codesnippet"
	"github.com/openctemio/sdk-go/pkg/ctis"
)

// fillCode gives every location of a code finding (the finding, its related
// locations, each data flow step) the flagged lines and five lines around
// them, read from the scanned tree at base (ctis/v2/codesnippet). Semgrep
// without a login writes "requires login" in place of the matched lines and
// trivy names a misconfiguration's lines only: without this the platform
// shows no code. The tree is opened as an os.Root, so no path, ".." or
// symbolic link leaves it; credentials in the code are masked and a secret
// finding is never read. A tree that cannot be opened leaves the report as
// it is.
func fillCode(r *ctis.Report, base string) codesnippet.Stats {
	rt, err := os.OpenRoot(base)
	if err != nil {
		return codesnippet.Stats{}
	}
	defer func() { _ = rt.Close() }()
	return codesnippet.Fill(r, rt.FS(), codesnippet.Options{})
}
