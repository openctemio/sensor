package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/sdk-go/pkg/httpsec"
	"github.com/openctemio/sdk-go/pkg/sensorproto/pairing"
)

const unauthenticated = `{"type":"https://openctem.io/problems/sensor/unauthenticated","title":"Unauthenticated","status":401}`

// named gives a loopback test server a host name, as a container sees a
// platform: the check refuses loopback addresses by name.
func named(t *testing.T, srv *httptest.Server, host string) string {
	t.Helper()
	u, _ := url.Parse(srv.URL)
	old := installClient
	installClient = func() *http.Client {
		c := httpsec.NewAPIClient(2 * time.Second)
		tr := c.Transport.(*http.Transport).Clone()
		tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, u.Host)
		}
		c.Transport = tr
		return c
	}
	t.Cleanup(func() { installClient = old; httpsec.SetAPIProxy(httpsec.ProxySetting{}) })
	return u.Scheme + "://" + host + ":" + u.Port()
}

func answer(status int, body, date string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if date != "" {
			w.Header().Set("Date", date)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

func at(d time.Duration) string { return time.Now().Add(d).UTC().Format(http.TimeFormat) }

// Every reason a platform cannot be used is said in one sentence.
func TestCheckPlatform_SaysWhatIsWrong(t *testing.T) {
	t.Setenv("SENSOR_ALLOW_INSECURE_HTTP", "1")
	for _, c := range []struct {
		name    string
		handler http.HandlerFunc
		says    string // "" passes
	}{
		{"does not know this sensor yet", answer(401, unauthenticated, ""), ""},
		{"public hello", answer(200, `{"protocol":2,"features":["pairing_answer_signed"]}`, ""), ""},
		{"too old", answer(200, `{"protocol":2,"features":["other"]}`, ""), "too old for this sensor"},
		{"another web server", answer(200, "<html>", ""), "not as an OpenCTEM platform"},
		{"another server's 404", answer(404, "nope", ""), "not as an OpenCTEM platform"},
		{"starting", answer(503, "", ""), "is not ready (HTTP 503)"},
		{"host clock behind", answer(401, unauthenticated, at(7*time.Minute)), "7m0s behind the platform's. Turn on time sync"},
		{"host clock ahead", answer(401, unauthenticated, at(-10*time.Minute)), "ahead of the platform's"},
		{"clock within the tolerance", answer(401, unauthenticated, at(90*time.Second)), ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewServer(c.handler)
			defer srv.Close()
			err := checkPlatform(context.Background(), installPlan{URL: named(t, srv, "ctem.example.com")})
			if c.says == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.says) || strings.Contains(err.Error(), "\n") {
				t.Fatalf("err = %v, want one sentence with %q", err, c.says)
			}
		})
	}
}

func TestCheckPlatform_Unreachable(t *testing.T) {
	t.Setenv("SENSOR_ALLOW_INSECURE_HTTP", "1")
	t.Cleanup(func() { httpsec.SetAPIProxy(httpsec.ProxySetting{}) })
	closed := httptest.NewServer(http.NotFoundHandler())
	closedURL := named(t, closed, "ctem.example.com")
	closed.Close()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusProxyAuthRequired) }))
	defer proxy.Close()
	port := closedURL[strings.LastIndex(closedURL, ":")+1:]
	err := checkPlatform(context.Background(), installPlan{URL: closedURL})
	if err == nil || !strings.Contains(err.Error(), "Cannot reach ctem.example.com:"+port+" from a container on this host (refused). Open outbound port "+port) {
		t.Errorf("closed port: %v", err)
	}
	installClient = func() *http.Client { return httpsec.NewAPIClient(5 * time.Second) }
	for _, c := range []struct{ name, url, proxy, says string }{
		{"loopback", "https://localhost:8443", "", "inside a container it is the container"},
		{"loopback address", "https://127.0.0.1", "", "inside a container it is the container"},
		{"proxy that wants a login", "https://ctem.example.com", proxy.URL, "wants a user and a password"},
		{"proxy that is not there", "https://ctem.example.com", closed.URL, "Cannot reach the proxy"},
		{"name that does not exist", "https://ctem.invalid", "", "ctem.invalid does not resolve"},
	} {
		err := checkPlatform(context.Background(), installPlan{URL: c.url, Proxy: c.proxy})
		if err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v, want %q", c.name, err, c.says)
		}
	}
}

// A private certificate: refused without a join value, refused when it is
// not the one in the join value.
func TestCheckPlatform_PrivateCertificate(t *testing.T) {
	srv := httptest.NewUnstartedServer(answer(401, unauthenticated, ""))
	srv.StartTLS()
	defer srv.Close()
	base := named(t, srv, "example.com") // a name in the test certificate
	err := checkPlatform(context.Background(), installPlan{URL: base})
	if err == nil || !strings.Contains(err.Error(), "does not trust the certificate") {
		t.Errorf("without a join value: %v", err)
	}
	j := &pairing.Join{Organization: "acme", CASHA256: []string{strings.Repeat("0a", 32)}}
	err = checkPlatform(context.Background(), installPlan{URL: base, Join: j})
	if err == nil || !strings.Contains(err.Error(), "not the one in this command") {
		t.Errorf("another certificate: %v", err)
	}
}
