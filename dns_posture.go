package main

import (
	"context"
	"os"
	"strings"
	"time"

	contract "github.com/openctemio/contract/dnsposture"
	"github.com/openctemio/sdk-go/pkg/core"
	"github.com/openctemio/sdk-go/pkg/dnsposture"
	"github.com/openctemio/sdk-go/pkg/sensorkit"
)

// checkDNSPostureResolver is the config report's check of the resolver the
// DNS posture lookups ask.
const checkDNSPostureResolver = "network.dns_posture_resolver"

// dnsPostureKit is what serveDNSPosture needs of the sensor kit.
type dnsPostureKit interface {
	ServeDNSPosture() (bool, error)
	ReportCheck(c core.ConfigCheck)
}

// serveDNSPosture turns the DNS posture lookups on where the kit serves them
// and checks their resolver beside the start: a slow resolver never holds the
// sensor up.
func serveDNSPosture(kit dnsPostureKit, resolver func() (contract.Asker, error)) error {
	on, err := kit.ServeDNSPosture()
	if err != nil || !on {
		return err
	}
	go func() {
		r, err := resolver()
		if err != nil {
			return // the kit just built the same client
		}
		kit.ReportCheck(dnsPostureResolverCheck(context.Background(), r))
	}()
	return nil
}

// postureResolver is the client of the resolver the kit's lookups ask.
func postureResolver() (contract.Asker, error) {
	var cfg dnsposture.Config
	if v := strings.TrimSpace(os.Getenv(sensorkit.EnvDNSResolver)); v != "" {
		cfg.Resolvers = strings.Split(v, ",")
	}
	return dnsposture.New(cfg)
}

// dnsPostureResolverCheck asks the resolver one question about the DNS root:
// whether it answers, and whether it validates DNSSEC. It is information, not
// a problem of the sensor: only the DNS posture lookups use this resolver.
func dnsPostureResolverCheck(ctx context.Context, r contract.Asker) core.ConfigCheck {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c := core.ConfigCheck{ID: checkDNSPostureResolver, Status: core.CheckWarn, Severity: core.SeverityInfo,
		Keys: []string{sensorkit.EnvDNSResolver}}
	rep, err := r.Ask(ctx, contract.Question{Name: ".", Type: "SOA", DNSSEC: true})
	switch {
	case err != nil || rep.RCode != contract.RCodeNoError:
		c.Code, c.Summary = "no_answer", "the resolver of the DNS posture lookups does not answer: they will report every question as failed"
	case !rep.AuthenticatedData:
		c.Code, c.Summary = "not_validating", "the resolver of the DNS posture lookups does not validate DNSSEC: a broken chain cannot be told"
	default:
		c.Status, c.Code, c.Summary = core.CheckPass, "validating", "the resolver of the DNS posture lookups answers and validates DNSSEC"
	}
	return c
}
