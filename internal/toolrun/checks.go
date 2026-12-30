package toolrun

import (
	"context"

	"github.com/openctemio/sdk-go/pkg/ctis"
	"github.com/openctemio/sdk-go/pkg/runlog"
	"github.com/openctemio/sensor/internal/runchecks"
)

// recordChecks takes the ids of the checks the tool ran off its report
// (they never reach the platform as a property) and records them in the
// job's run log.
func recordChecks(ctx context.Context, r *ctis.Report) {
	ids, total := runchecks.Take(r)
	rec := runlog.FromContext(ctx)
	if list, n, told := runchecks.TakeNotRun(r); told {
		rec.AddChecksNotRun(list, n)
	}
	if len(ids) == 0 {
		return
	}
	rec.AddChecks(ids...)
	rec.SetChecksTotal(total)
}
