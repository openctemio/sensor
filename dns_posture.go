package main

import (
	"context"

	contract "github.com/openctemio/contract/dnsposture"
	"github.com/openctemio/sdk-go/pkg/core"
)

const checkDNSPostureResolver = "network.dns_posture_resolver"

type dnsPostureKit interface {
	ServeDNSPosture() (bool, error)
	ReportCheck(c core.ConfigCheck)
}

func serveDNSPosture(dnsPostureKit, func() (contract.Asker, error)) error { return nil }

func dnsPostureResolverCheck(context.Context, contract.Asker) core.ConfigCheck {
	return core.ConfigCheck{}
}
