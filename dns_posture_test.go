package main

import (
	"context"
	"errors"
	"testing"
	"time"

	contract "github.com/openctemio/contract/dnsposture"
	"github.com/openctemio/sdk-go/pkg/core"
	"github.com/openctemio/sdk-go/pkg/sensorkit"
)

type resolverAnswer struct {
	rep   contract.Reply
	err   error
	asked []string
}

func (r *resolverAnswer) Ask(_ context.Context, q contract.Question) (contract.Reply, error) {
	r.asked = append(r.asked, q.String())
	return r.rep, r.err
}

// The check says whether the resolver answers and validates DNSSEC. It is
// information: a sensor with another resolver works, and only the DNS posture
// lookups need this one.
func TestDNSPostureResolverCheck(t *testing.T) {
	for _, c := range []struct {
		name         string
		rep          contract.Reply
		err          error
		status, code string
	}{
		{"validates", contract.Reply{RCode: contract.RCodeNoError, AuthenticatedData: true}, nil, core.CheckPass, "validating"},
		{"does not validate", contract.Reply{RCode: contract.RCodeNoError}, nil, core.CheckWarn, "not_validating"},
		{"refuses", contract.Reply{RCode: contract.RCodeRefused}, nil, core.CheckWarn, "no_answer"},
		{"times out", contract.Reply{}, contract.ErrTimeout, core.CheckWarn, "no_answer"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := &resolverAnswer{rep: c.rep, err: c.err}
			got := dnsPostureResolverCheck(context.Background(), r)
			if got.ID != checkDNSPostureResolver || got.Status != c.status || got.Code != c.code || got.Severity != core.SeverityInfo || got.Summary == "" {
				t.Fatalf("%+v", got)
			}
			// One question, about no organization's name.
			if len(r.asked) != 1 || r.asked[0] != "SOA . +dnssec" {
				t.Fatalf("asked %v", r.asked)
			}
		})
	}
}

type fakePostureKit struct {
	on     bool
	err    error
	checks chan core.ConfigCheck
}

func (f *fakePostureKit) ServeDNSPosture() (bool, error) { return f.on, f.err }
func (f *fakePostureKit) ReportCheck(c core.ConfigCheck) { f.checks <- c }

// The resolver is checked beside the start, never before it, and only on a
// sensor that serves the lookups.
func TestServeDNSPosture(t *testing.T) {
	block := make(chan struct{})
	asker := func() (contract.Asker, error) {
		<-block
		return &resolverAnswer{rep: contract.Reply{RCode: contract.RCodeNoError}}, nil
	}
	k := &fakePostureKit{on: true, checks: make(chan core.ConfigCheck, 1)}
	if err := serveDNSPosture(k, asker); err != nil { // returns while the check still waits
		t.Fatal(err)
	}
	close(block)
	select {
	case c := <-k.checks:
		if c.Code != "not_validating" {
			t.Fatalf("%+v", c)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no check reported")
	}

	never := func() (contract.Asker, error) {
		t.Error("asked on a sensor that serves no lookups")
		return nil, errors.New("no")
	}
	if err := serveDNSPosture(&fakePostureKit{}, never); err != nil {
		t.Fatal(err)
	}
	usage := &sensorkit.Error{Code: sensorkit.ExitUsage, Err: errors.New("SENSOR_DNS_POSTURE=1: cannot")}
	if err := serveDNSPosture(&fakePostureKit{err: usage}, never); !errors.Is(err, usage) {
		t.Fatalf("err %v", err)
	}
}
