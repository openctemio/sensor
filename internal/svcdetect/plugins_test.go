package svcdetect

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

// nervaModule is the nerva version whose plugins were audited.
const nervaModule = "github.com/praetorian-inc/nerva"

// auditedSources are the sha256 digests of every non-test Go file of every
// nerva package the tool links (nerva v1.84.0, read for the audit in
// plugins.go). A nerva upgrade that changes any of them, or adds a file or
// a package, fails here until the changed code is audited again and the
// digests are updated with the audit.
//
// v1.84.3 re-audit: pkg/plugins gains remote_access.go (protocol name
// constants and the ServiceRemoteAccess metadata type, no I/O) and one
// Metadata() case in types.go for them; the new pkg/plugins/services/rat
// plugin package is not linked by this tool, so what we send is unchanged.
//
// v1.92.4 re-audit: with Misconfigs and Deep false nothing new is sent and
// no new connection is opened. ftp now frames the 220 greeting with
// net/textproto over the given connection (one RFC 959 reply, at most 64 KiB
// more, under the plugin timeout; boundedConn caps it anyway), so the banner
// is the greeting reply only, not every byte the server sent. New
// Misconfigs-only code, never reached here: the ftp USER/PASS anonymous
// login; STARTTLS/STLS upgrades and TLS version and cipher re-dials in imap,
// pop3, smtp, mssql and rdp (through Target.DialTCP, which returns
// errNoDial); end-of-life findings in mssql, rdp and vnc. imap and pop3 no
// longer panic on a bare "* OK" / "+OK" greeting, and rdp bounds-checks the
// NTLM target info. rdp now imports pkg/plugins/oseol: an offline OS
// end-of-life lookup over an embedded JSON snapshot (parsed once at init,
// RE2 regexes, no I/O), called only from rdp's Misconfigs branch.
// pkg/plugins gains redirect.go (URL path comparison) and
// tlscheck_versions.go (Misconfigs-only TLS probes), catalog entries and
// metadata fields; pluginutils is unchanged.
//
// v1.94.2 re-audit: only mongodb.go changed. Its Run body moved into
// runMongoDB, unchanged apart from the transport and TLS flag on the
// result, and a new TCPTLS/mongodb plugin runs the same handshake over the
// TLS connection it is given (no dial, no credentials, listDatabases still
// Misconfigs only). It is allowed like TCPTLS/redis.
//
// v1.94.7 re-audit: with Misconfigs and Deep false nothing new is sent and no
// new connection is opened. CheckTLS and ProbeTLSMisconfigs, reached only from
// Misconfigs branches, also probe post-quantum key exchange (the new
// tlscheck_pqc.go: TLS handshakes over the given dialer, no application data,
// no init). mongodb over TLS calls CheckTLS, and smtp (STARTTLS) and mssql
// retry or re-dial TLS, all under Misconfigs. pkg/plugins gains
// Target.DialUDP and FollowupUDP (falls back to net.DialTimeout); no linked
// plugin calls it.
var auditedSources = map[string]string{
	"pkg/plugins/finding_catalog.go":              "33345b124ed0c8b1d09ffb073511abb0e42a35374c920796644dbed23edf6939",
	"pkg/plugins/plugins.go":                      "3bfb9216313aaf4c76a3032eab1e5a7fc9681e8a44eb262c27edb4aa1938e36e",
	"pkg/plugins/redirect.go":                     "958b790be686b5c274d1c6cabd5855dd499992c3f4b93061f05e0f6168183e58",
	"pkg/plugins/remote_access.go":                "d1f375f50a6234eae8080527ac952dea5c3cf9acee7767978d995e31cd132d52",
	"pkg/plugins/tlscheck_ciphers.go":             "20d81822a56b861ea611c93bd09a3789991f5e0d1115f2e1a52fdf5bb534467d",
	"pkg/plugins/tlscheck.go":                     "8961476f21261ccbab345d3233ced19949abb3f99eef372a6f00065318ff4c6f",
	"pkg/plugins/tlscheck_pqc.go":                 "68576f8cd751e10bf9be96d41afa85b47e2cffbffb2231f135d9da991840a78e",
	"pkg/plugins/tlscheck_versions.go":            "a2f566537c2a95db2dd2ce65273e59db5685ce9179ef9816ec8352010297e303",
	"pkg/plugins/types.go":                        "8b100d457b6e1af8365e81f094e1ca060c0861ba9bd9b1f53c008a005b055e54",
	"pkg/plugins/oseol/assessment.go":             "6d2ccb225097c171ff5b2be5841869ec73b009fde99296347484a137383b0793",
	"pkg/plugins/oseol/enrich.go":                 "34edb3a3fb45931172db593a31012dbb45f5b516775c9914e8c00e30aa1d9105",
	"pkg/plugins/oseol/identify.go":               "5509a910986e1e69e1886a7227a0b36e924712ec02347dd5fd80434c61457b47",
	"pkg/plugins/oseol/lifecycle.go":              "d57c16c915453c3e629224cb31af6733df82b2fe979704aa9d4d5a9f27750f58",
	"pkg/plugins/oseol/oseol.go":                  "79b01f69b7fea2e4f45e94bd1d47c98c37a312fd31291ca8221ba9b8a8902a74",
	"pkg/plugins/oseol/packages.go":               "b90b034fb1ba28b414e56dc59235a5dd3cfecc43b6f7899d81d1b4c8556f5e14",
	"pkg/plugins/oseol/products.go":               "687a20f411c25e9dbfdc254d9dbb46cd20aa6077598835329ef06db22035add3",
	"pkg/plugins/oseol/windows.go":                "ddbbdecf2c1cea83d9440dbad756f9680c703f9166380a447ba1208731a1c8dc",
	"pkg/plugins/pluginutils/error.go":            "8d840db957654460595de2f8bda00374e3b13a8544f2afa792f469197448439b",
	"pkg/plugins/pluginutils/grpc_utils.go":       "a84c36cccd7bf7c395a58bcb63de01921d8f0c65e16a8d68befde577588f7eec",
	"pkg/plugins/pluginutils/requests.go":         "6df0e6de637740a2971d58665fa0101268e488ceff6123dfd0d151832f653ee1",
	"pkg/plugins/services/ftp/ftp.go":             "af7d9447d19472edcfdcddbb83745bb65bc0c4e1e4d94a235969b00855f74c6c",
	"pkg/plugins/services/imap/imap.go":           "03c6a6104ca7b6b62435c81c9ae093f30603387ea481191a4c2de788bf9edd07",
	"pkg/plugins/services/memcached/memcached.go": "3eed9421ea883ba078c91078e17284ae2cc533795602bad99ffa7be578eec8e7",
	"pkg/plugins/services/mongodb/mongodb.go":     "0358cba7ea460e673c0bf1d67b6803ffd6ee3753e507db3831aab6617b2bdc6f",
	"pkg/plugins/services/mssql/mssql.go":         "dae0942f397bf63ce62c9a9a72ff4e13212a01554abc25ae527d181817400675",
	"pkg/plugins/services/mysql/mysql.go":         "dcd9edd93b78d6a8df34dbf6c9aedeb4afea878c7d8e3569168c3dcd37bbc1aa",
	"pkg/plugins/services/pop3/pop3.go":           "5e66d40921f0673f464b6c55d129fc764b9fcaf0021d100271bc92b8d6d2afde",
	"pkg/plugins/services/rdp/rdp.go":             "b2124d1489b43e97644653b29ed95529d3f6037f70c3db2c80912cfddbee2fcc",
	"pkg/plugins/services/redis/redis.go":         "122b0702e87f0de8f11bb7f378115ef8cea914d0fb7f63a67fa73f4875eed88f",
	"pkg/plugins/services/rsync/rsync.go":         "82f92144790475e3b9767c7704e33ea6ba378835367bf134f8bf551fa2ec3669",
	"pkg/plugins/services/smtp/smtp.go":           "6f750e527d95f1b7f8ca0afea8b6506a25a9ab9ba8e196786cc02b6c86856bf9",
	"pkg/plugins/services/telnet/telnet.go":       "7be073b4c54dd55e374b8e611f637051fa5c380292cab877f029215ab7e5a1aa",
	"pkg/plugins/services/vnc/vnc.go":             "7a8a2078d04aa1b1f6ba4e07005975337d3367283343a7c139e51296e6772819",
}

// moduleDir is the module cache directory of the nerva version this module
// requires.
func moduleDir(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", nervaModule).Output()
	if err != nil {
		t.Fatalf("go list -m %s: %v", nervaModule, err)
	}
	dir := strings.TrimSpace(string(out))
	if dir == "" {
		t.Fatalf("%s is not in the module cache", nervaModule)
	}
	return dir
}

func TestNervaSourcesAreTheAuditedOnes(t *testing.T) {
	dir := moduleDir(t)
	// The nerva packages linked into the tool are exactly the audited ones.
	out, err := exec.Command("go", "list", "-deps", ".").Output()
	if err != nil {
		t.Fatalf("go list -deps: %v", err)
	}
	var linked []string
	for _, p := range strings.Fields(string(out)) {
		if rest, ok := strings.CutPrefix(p, nervaModule+"/"); ok {
			linked = append(linked, rest)
		}
	}
	var audited []string
	for f := range auditedSources {
		if d := filepath.Dir(f); !slices.Contains(audited, d) {
			audited = append(audited, d)
		}
	}
	slices.Sort(linked)
	slices.Sort(audited)
	if !slices.Equal(linked, audited) {
		t.Fatalf("linked nerva packages %v, audited %v: audit the new package before linking it", linked, audited)
	}
	// Every non-test file of those packages has its audited digest.
	seen := map[string]bool{}
	for _, pkg := range audited {
		files, err := filepath.Glob(filepath.Join(dir, pkg, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			rel := filepath.ToSlash(strings.TrimPrefix(f, dir+string(filepath.Separator)))
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(b)
			seen[rel] = true
			want, ok := auditedSources[rel]
			if !ok {
				t.Errorf("%s: a new file in an audited package: audit it and add its digest", rel)
				continue
			}
			if got := hex.EncodeToString(sum[:]); got != want {
				t.Errorf("%s changed (sha256 %s, audited %s): audit the change and update the digest", rel, got, want)
			}
		}
	}
	for f := range auditedSources {
		if !seen[f] {
			t.Errorf("%s: audited but no longer in the module", f)
		}
	}
}

// The plugins registered in this binary are the allowed ones plus the
// listed ones an allowed package registers and the tool never runs.
func TestRegisteredPluginsAreTheAllowList(t *testing.T) {
	var registered []string
	for proto, list := range plugins.Plugins {
		for _, p := range list {
			registered = append(registered, pluginKey{proto, p.Name()}.String())
		}
	}
	var want []string
	for _, a := range allowList {
		want = append(want, a.key.String())
	}
	for _, k := range registeredUnused {
		want = append(want, k.String())
	}
	slices.Sort(registered)
	slices.Sort(want)
	if !slices.Equal(registered, want) {
		t.Fatalf("registered plugins %v, want %v", registered, want)
	}
	if len(nervaProbes) != len(allowList) {
		t.Fatalf("%d probes from %d allowed plugins", len(nervaProbes), len(allowList))
	}
	// No probe is a TCPTLS/rdp (CredSSP and NTLM), whatever its name.
	for _, p := range nervaProbes {
		if p.tls && p.name == "rdp" {
			t.Fatal("the RDP CredSSP plugin is run")
		}
	}
}
