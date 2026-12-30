package nuclei

import (
	"cmp"
	"context"
	"regexp"
	"slices"
	"strconv"

	"github.com/openctemio/sdk-go/pkg/adapt"
	"github.com/openctemio/sdk-go/pkg/runlog"
	"github.com/openctemio/sdk-go/pkg/sensorkit/egress"
	"github.com/openctemio/sensor/internal/egressenv"
)

// Which answers of a confined run came from the task's relay. The relay
// remembers, by address, the requests it answered itself; the trace names the
// template behind each address. A request on the relay's list that no line
// accounts for with its query is looked for without it, and then counts against
// every check of the host, or makes the list short (a redirect the relay could
// not see): it never counts as answered.
//
// A template with a Host header of its own is known beforehand: nuclei asks a
// proxy for the host in that header, not for its target. Over http:// such a
// request does not arrive, and the trace names the target as if it had.

// probeRequests is how many requests nuclei may send to a host's root before
// its templates, to see whether it is a web server. They are in no trace line.
const probeRequests = 2

// sentRequests counts the requests of a run by template and address.
type sentRequests struct {
	names  []string // of templates and destinations, by number
	number map[string]uint32
	count  map[sentRequest]sentCount
	// full: some requests are not in count.
	full bool
}

// sentRequest is small: a run has up to a million.
type sentRequest struct {
	template, dest uint32
	path           uint64
	query          uint32
	plain          bool // http://
}

// sentCount is how many requests there were, and how many got an answer.
type sentCount struct{ all, answered uint32 }

func (s *sentRequests) id(name string) uint32 {
	n, ok := s.number[name]
	if !ok {
		if s.number == nil {
			s.number, s.count = map[string]uint32{}, map[sentRequest]sentCount{}
		}
		n = uint32(len(s.names)) //nolint:gosec // bounded by the templates and hosts of a run
		s.number[name] = n
		s.names = append(s.names, name)
	}
	return n
}

func keyNumber(key string) uint64 {
	n, _ := strconv.ParseUint(key, 16, 64)
	return n
}

func (s *sentRequests) add(tpl string, a egress.Address, plain, answered bool) {
	r := sentRequest{s.id(tpl), s.id(a.Dest), keyNumber(a.Path), uint32(keyNumber(a.Query)), plain} //nolint:gosec // a part of the hash is enough
	n, known := s.count[r]
	if !known && len(s.count) >= maxTracedRequests {
		s.full = true
		return
	}
	n.all++
	if answered {
		n.answered++
	}
	s.count[r] = n
}

// relayAnswered takes back the answers that came from the relay. The hosts it
// returns have more of them than the relay lists: they are not covered.
func (t *checkTrace) relayAnswered(ctx context.Context) (gaps []adapt.Gap) {
	if !t.confined || len(t.sent.names) == 0 {
		return nil
	}
	// The run may have ended because ctx did: the relay is still there.
	list, err := egress.AskNoAnswer(context.WithoutCancel(ctx), egressenv.Proxy())
	if err != nil || t.beforeErr != nil {
		t.cut = true
		return nil
	}
	list = list.Since(t.before)
	t.cut = t.cut || list.Short

	toHost := map[string]int{}
	for r, n := range t.sent.count {
		toHost[egress.Address{Dest: t.sent.names[r.dest]}.Host()] += int(n.all)
	}
	exact, byPath := t.askedAt(list, true), t.askedAt(list, false)
	ownHost := t.ownHostRequests()

	undelivered := map[place]int{} // requests on the list, without their query
	for _, u := range list.Requests {
		undelivered[placeOf(u.Address, false)] += u.Count
	}
	// What no line accounts for, and how many requests that is by path.
	var rest []egress.Undelivered
	excess, counted := map[uint64]int{}, map[place]bool{}
	for _, u := range list.Requests {
		n := t.unanswer(exact[placeOf(u.Address, true)], u.Host())
		led := 0 // requests to an address whose redirects led here
		for _, from := range u.From {
			c := t.unanswer(exact[placeOf(from, true)], from.Host())
			if c == 0 {
				c = t.unanswer(byPath[placeOf(from, false)], from.Host())
			}
			led += c
		}
		if !t.sent.full && (u.Count <= n || led > 0) {
			continue
		}
		at := placeOf(u.Address, false)
		n = t.unanswer(byPath[at], u.Host())
		switch {
		case !t.sent.full && undelivered[at] <= n:
		case list.Key.IsRoot(u.Address) && u.Count <= n+probeRequests && len(u.From) == 0 && t.blameHost(u.Host()):
			// nuclei's own look at the host
		default:
			rest = append(rest, u)
			if !counted[at] {
				counted[at] = true
				excess[at.path] += undelivered[at] - n
			}
		}
	}
	for _, u := range rest {
		if path := keyNumber(u.Path); !t.sent.full && len(u.From) == 0 && excess[path] <= ownHost[path] {
			continue // sent to the host in a template's own header
		}
		for _, from := range u.From {
			t.blameHost(from.Host())
		}
		if !t.blameHost(u.Host()) || list.Opaque {
			t.cut = true // another host may have led there
		}
	}
	for host, n := range list.Hosts {
		if n > toHost[host]+probeRequests {
			t.cut = true
		}
		gaps = append(gaps, unansweredGap(host))
	}
	return gaps
}

// place is an address, or without its query a path of a host and port.
type place struct {
	dest  string
	path  uint64
	query uint32
}

func placeOf(a egress.Address, withQuery bool) place {
	p := place{dest: a.Dest, path: keyNumber(a.Path)}
	if withQuery {
		p.query = uint32(keyNumber(a.Query)) //nolint:gosec // as in sentRequests.add
	}
	return p
}

// asked are the templates that asked a place, and the number of requests.
type asked struct {
	templates []string
	count     int
}

// askedAt are the templates behind the places of list.
func (t *checkTrace) askedAt(list egress.NoAnswer, withQuery bool) map[place]*asked {
	out := map[place]*asked{}
	for _, u := range list.Requests {
		for _, a := range append([]egress.Address{u.Address}, u.From...) {
			out[placeOf(a, withQuery)] = &asked{}
		}
	}
	for r, n := range t.sent.count {
		p := place{dest: t.sent.names[r.dest], path: r.path}
		if withQuery {
			p.query = r.query
		}
		if as := out[p]; as != nil {
			as.templates = append(as.templates, t.sent.names[r.template])
			as.count += int(n.all)
		}
	}
	return out
}

// unanswer takes back the answers host gave to the templates of a, and returns
// how many requests they were.
func (t *checkTrace) unanswer(a *asked, host string) int {
	for _, tpl := range a.templates {
		t.answered[tracedPair{tpl, host}] = false
	}
	return a.count
}

// ownHostRequests takes back the answers to the http:// requests of templates
// with a Host header of their own, and returns how many there were, by path.
func (t *checkTrace) ownHostRequests() map[uint64]int {
	own, out := map[uint32]hostHeader{}, map[uint64]int{}
	for r, n := range t.sent.count {
		if !r.plain {
			continue
		}
		h, known := own[r.template]
		if !known {
			h = readHostHeader(t.sent.names[r.template], t.roots)
			own[r.template] = h
		}
		if !h.own {
			continue
		}
		t.answered[tracedPair{t.sent.names[r.template], egress.Address{Dest: t.sent.names[r.dest]}.Host()}] = false
		if !h.tunnel {
			out[r.path] += int(n.answered)
		}
	}
	return out
}

// hostHeader says whether a template has a Host header that is not its
// target. tunnel: some of its requests are sent byte for byte, which arrive.
type hostHeader struct{ own, tunnel bool }

// maxHostHeaderBytes bounds what is read of a template for its Host header. One
// that is longer and has it further on counts like any request nobody
// accounts for.
const maxHostHeaderBytes = 1 << 20

var (
	hostHeaderRE = regexp.MustCompile(`(?im)(?:^|[{,]|- |\\n)[ \t]*["']?host["']?[ \t]*:[ \t]*([^\r\n]*)`)
	targetHostRE = regexp.MustCompile(`(?i)^["']?(?:\{\{hostname\}\}|\{\{host\}\}:\{\{port\}\})(?:["' \t]*$|["']?\\r|["']?\\n|["']?[ \t]*[,}])`)
	unsafeRE     = regexp.MustCompile(`(?m)^[ \t-]*unsafe:[ \t]*true`)
)

func readHostHeader(tpl string, roots []string) (h hostHeader) {
	text := templateText(tpl, roots, maxHostHeaderBytes)
	for _, m := range hostHeaderRE.FindAllSubmatch(text, -1) {
		h.own = h.own || !targetHostRE.Match(m[1])
	}
	h.tunnel = h.own && unsafeRE.Match(text)
	return h
}

// blameHost takes back the answers of every check of host; false when none
// asked it.
func (t *checkTrace) blameHost(host string) bool {
	any := false
	for p := range t.answered {
		if p.host == host {
			any, t.answered[p] = true, false
		}
	}
	return any
}

func unansweredGap(host string) adapt.Gap {
	return adapt.Gap{Host: host, Reason: adapt.GapChecksUnanswered, Detail: "too many checks got no answer to list them"}
}

// fitNotRun leaves the hosts in gaps out of list, and then the host with the
// most entries, and the next, until at most room are left; each becomes a gap.
// Entries without a host stay.
func fitNotRun(list []runlog.NotRun, room int, gaps []adapt.Gap) ([]runlog.NotRun, []adapt.Gap) {
	perHost, left := map[string]int{}, len(list)
	for _, n := range list {
		if len(n.Hosts) == 1 {
			perHost[n.Hosts[0]]++
		}
	}
	out := map[string]bool{}
	for _, g := range gaps {
		out[g.Host] = true
		left -= perHost[g.Host]
		delete(perHost, g.Host)
	}
	hosts := make([]string, 0, len(perHost))
	for h := range perHost {
		hosts = append(hosts, h)
	}
	slices.SortFunc(hosts, func(a, b string) int {
		return cmp.Or(cmp.Compare(perHost[b], perHost[a]), cmp.Compare(a, b))
	})
	for _, h := range hosts {
		if left <= room {
			break
		}
		out[h] = true
		left -= perHost[h]
		gaps = append(gaps, unansweredGap(h))
	}
	kept := slices.DeleteFunc(slices.Clone(list), func(n runlog.NotRun) bool { return len(n.Hosts) == 1 && out[n.Hosts[0]] })
	return kept, gaps
}
