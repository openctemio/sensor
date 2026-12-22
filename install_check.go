package main

// The checks of `install` before anything reaches the host: can a container
// on this host reach the platform, is it the platform the command names, and
// do the clocks agree. Every failure is one sentence that says what to do.

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/openctemio/sdk-go/pkg/httpsec"
	"github.com/openctemio/sdk-go/pkg/sensorkit"
	protov2 "github.com/openctemio/sdk-go/pkg/sensorproto/v2"
	"github.com/openctemio/sdk-go/pkg/sensorsig"
	"github.com/openctemio/sdk-go/pkg/useragent"
)

// installError is a failed check in the words the person reads.
type installError struct {
	says  string
	cause error
}

func (e *installError) Error() string { return e.says }
func (e *installError) Unwrap() error { return e.cause }

func installFail(cause error, format string, a ...any) error {
	return &installError{fmt.Sprintf(format, a...), cause}
}

// checkPlatform asks the platform for its hello, without credentials.
func checkPlatform(ctx context.Context, p installPlan) error {
	u, err := url.Parse(p.URL)
	if err != nil {
		return err
	}
	if installLoopback(u) {
		return installFail(nil, "%s is this machine only to itself: inside a container it is the container. Use the address other machines reach the platform on.", u.Hostname())
	}
	proxies, err := sensorkit.ResolveProxies(sensorkit.ProxyOptions{Control: p.Proxy})
	if err != nil {
		return err
	}
	proxies.Apply()
	state, err := os.MkdirTemp("", "openctem-install-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(state) }()
	// Its own warnings name settings the person never typed; the request
	// below fails with a sentence for them.
	if err := sensorkit.TrustJoinCA(p.URL, state, p.Join, io.Discard); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.URL+protov2.PathPrefix+protov2.HelloPath, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", protov2.MediaTypeJSON+", "+protov2.MediaTypeProblem)
	req.Header.Set("User-Agent", useragent.String())
	resp, err := installClient().Do(req)
	if err != nil {
		return explainUnreachable(u, p, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return checkHello(u, resp, body, time.Now())
}

// checkHello reads the platform's answer: a hello, or the 401 a platform
// gives to a sensor it does not know yet.
func checkHello(u *url.URL, resp *http.Response, body []byte, now time.Time) error {
	var hello protov2.Hello
	isHello := resp.StatusCode == http.StatusOK && json.Unmarshal(body, &hello) == nil && (hello.Protocol != 0 || len(hello.Features) > 0)
	switch {
	case resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests:
		return installFail(nil, "%s answers, but it is not ready (HTTP %d). Try again in a minute.", u.Host, resp.StatusCode)
	case !isHello && protov2.ParseProblem(body) == nil:
		return installFail(nil, "%s answers, but not as an OpenCTEM platform (HTTP %d). Check the address: it is the one you open the console on.", u.Host, resp.StatusCode)
	case isHello && !slices.Contains(hello.Features, protov2.FeaturePairingAnswerSigned):
		return installFail(nil, "This platform is too old for this sensor. Update the platform, or use the install command its own console shows.")
	}
	if at, err := http.ParseTime(resp.Header.Get("Date")); err == nil {
		// Date has a precision of one second.
		if off := now.Sub(at); off > sensorsig.MaxClockSkew+time.Second || off < -sensorsig.MaxClockSkew {
			dir := "ahead of"
			if off < 0 {
				off, dir = -off, "behind"
			}
			return installFail(nil, "This host's clock is %s %s the platform's. Turn on time sync (timedatectl set-ntp true) and run the command again.", off.Round(time.Second), dir)
		}
	}
	return nil
}

func hostPort(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = "443"
		if u.Scheme == "http" {
			port = "80"
		}
	}
	return net.JoinHostPort(u.Hostname(), port)
}

// explainUnreachable turns a failed request into what to do about it.
func explainUnreachable(u *url.URL, p installPlan, err error) error {
	at := hostPort(u)
	var ua x509.UnknownAuthorityError
	var hn x509.HostnameError
	var ci x509.CertificateInvalidError
	var dns *net.DNSError
	var ne net.Error
	text := err.Error()
	switch {
	case errors.As(err, &ua) && p.Join != nil && len(p.Join.CASHA256) > 0:
		return installFail(err, "The platform's certificate is not the one in this command. Copy a new command from the console; if it still fails, something is intercepting the connection.")
	case errors.As(err, &ua):
		return installFail(err, "This host does not trust the certificate of %s. Copy the command from the console: it carries the certificate's fingerprint. If the platform uses a public certificate, something is intercepting the connection.", u.Host)
	case errors.As(err, &hn):
		return installFail(err, "The certificate of %s is for another name. Use the address you open the console on.", u.Host)
	case errors.As(err, &ci) && ci.Reason == x509.Expired:
		return installFail(err, "The certificate of %s is expired or not valid yet. Check this host's clock (timedatectl), then the platform's certificate.", u.Host)
	}
	if via, _ := httpsec.APIProxy().URLFor(u); via != nil {
		switch {
		case strings.Contains(text, "Proxy Authentication Required"):
			return installFail(err, "The proxy %s wants a user and a password. Use \"Show every step\" in the console, with the proxy in a file only root can read.", via.Host)
		case strings.Contains(text, "proxyconnect"), strings.Contains(text, "socks connect"):
			return installFail(err, "Cannot reach the proxy %s from a container on this host. Check its address.", via.Host)
		default:
			return installFail(err, "The proxy %s does not connect to %s. Allow that address on the proxy.", via.Host, at)
		}
	}
	why := "no connection"
	switch {
	case errors.As(err, &dns):
		return installFail(err, "The name %s does not resolve in a container on this host. Check the address and Docker's DNS.", u.Hostname())
	case strings.Contains(text, "connection refused"):
		why = "refused"
	case errors.As(err, &ne) && ne.Timeout():
		why = "timed out"
	}
	return installFail(err, "Cannot reach %s from a container on this host (%s). Open outbound port %s, or add --proxy http://proxy:3128 after the address if this network uses a proxy.", at, why, at[strings.LastIndex(at, ":")+1:])
}
