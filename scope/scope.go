// Package scope enforces a task's asset block/allow rules on what the agents
// actually do, as opposed to what the planner says it will do.
//
// The rules themselves (db.AssetInterceptRule) used to be consulted only when an
// intent was created or an asset inserted; the commands a worker then ran were
// bounded by prompt text alone. This package adds two enforcement points:
//
//   - CheckTool / CheckCommand / CheckURL run before a tool call and reject
//     commands whose visible connection targets are out of scope (command.go);
//   - a per-task gate proxy sits in front of every agent's HTTP egress and
//     rejects connections at dial time, which also covers redirects and requests
//     made from inside scripts (proxy.go).
//
// Neither can see raw sockets opened by arbitrary code (a Python script calling
// socket.connect, say). That needs a network-level allowlist on the host; see the
// deployment notes in README.md.
package scope

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
)

const (
	// ruleTTL bounds how stale a rule edit can be. Rules are read per connection,
	// so this only exists to keep a scan from issuing one query per request.
	ruleTTL    = 2 * time.Second
	dnsTTL     = 30 * time.Second
	dnsTimeout = 4 * time.Second
	// maxRange is the largest IP range checked address by address. Anything larger
	// must be covered by a single CIDR allow rule.
	maxRange = 1 << 16
)

// RuleSource loads the rules that apply to a set of tasks. *db.AssetStore
// implements it.
type RuleSource interface {
	ScopeRules(taskIDs []int64) (block, allow []db.AssetInterceptRule, err error)
}

// Gate evaluates targets against the current rules and owns the gate proxies.
type Gate struct {
	src RuleSource
	// upstream returns the proxy the gate forwards through (recording MITM, global
	// egress proxy, or "" for direct). Read per connection so settings apply live.
	upstream func() string
	lookup   func(ctx context.Context, host string) ([]netip.Addr, error)

	mu      sync.Mutex
	rules   map[string]cachedPolicy
	dns     map[string]cachedDNS
	proxies map[string]*gateProxy
	denied  map[string]time.Time // log dedup
	closed  bool
}

type cachedPolicy struct {
	p  policy
	at time.Time
}

type cachedDNS struct {
	ips []netip.Addr
	at  time.Time
}

// New builds a gate. upstream may be nil (always direct).
func New(src RuleSource, upstream func() string) *Gate {
	if upstream == nil {
		upstream = func() string { return "" }
	}
	return &Gate{
		src: src, upstream: upstream,
		lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
		rules: map[string]cachedPolicy{}, dns: map[string]cachedDNS{},
		proxies: map[string]*gateProxy{}, denied: map[string]time.Time{},
	}
}

// --- task attribution ---

type taskKey struct{}

// WithTasks binds the tasks whose rules govern tool calls made under ctx. Runs
// that are not about a task (plain chat) carry none and get only global rules.
func WithTasks(ctx context.Context, taskIDs ...int64) context.Context {
	return context.WithValue(ctx, taskKey{}, normalizeTasks(taskIDs))
}

// TasksFrom returns the tasks bound by WithTasks.
func TasksFrom(ctx context.Context) []int64 {
	ids, _ := ctx.Value(taskKey{}).([]int64)
	return ids
}

func normalizeTasks(ids []int64) []int64 {
	seen := map[int64]bool{}
	var out []int64
	for _, id := range ids {
		if id > 0 && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func tasksKey(ids []int64) string {
	var b strings.Builder
	for i, id := range ids {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.FormatInt(id, 10))
	}
	return b.String()
}

// --- policy ---

type policy struct{ block, allow []db.AssetInterceptRule }

// restricted reports whether an allowlist is in force. Without one, only block
// rules apply (matching db.EvaluateAssetGate).
func (p policy) restricted() bool { return db.HasEnabledRule(p.allow) }

func (p policy) usesIP() bool {
	for _, rs := range [][]db.AssetInterceptRule{p.block, p.allow} {
		for _, r := range rs {
			if r.Enabled && (r.Kind == "exact_ip" || r.Kind == "fuzzy_ip" || r.Kind == "cidr") {
				return true
			}
		}
	}
	return false
}

func (g *Gate) policy(tasks []int64) (policy, error) {
	key := tasksKey(tasks)
	g.mu.Lock()
	c, ok := g.rules[key]
	g.mu.Unlock()
	if ok && time.Since(c.at) < ruleTTL {
		return c.p, nil
	}
	block, allow, err := g.src.ScopeRules(tasks)
	if err != nil {
		return policy{}, err
	}
	p := policy{block: block, allow: allow}
	g.mu.Lock()
	g.rules[key] = cachedPolicy{p, time.Now()}
	g.mu.Unlock()
	return p, nil
}

// Target is one connection destination: a hostname, or an IP range (a single
// address has first == last).
type Target struct {
	raw         string
	host        string
	first, last netip.Addr
	url         string
	// weak marks a bare word that is only a target if it actually resolves, such
	// as "db" in `nmap db`, which is otherwise indistinguishable from an argument.
	weak bool
}

func (t Target) isIP() bool     { return t.first.IsValid() }
func (t Target) isSingle() bool { return t.isIP() && t.first == t.last }

func (t Target) isLoopback() bool {
	if t.isIP() {
		return (t.first.IsLoopback() && t.last.IsLoopback()) || (t.isSingle() && t.first.IsUnspecified())
	}
	return t.host == "localhost" || strings.HasSuffix(t.host, ".localhost")
}

// check evaluates one target. reason is empty when it is allowed. ips are the
// addresses the decision was based on, when it needed any: a caller that dials
// the target itself must dial one of these, so that a second DNS answer cannot
// redirect an approved name somewhere else.
func (g *Gate) check(ctx context.Context, p policy, t Target) (ips []netip.Addr, reason string) {
	switch {
	case t.isSingle():
		ips = []netip.Addr{t.first}
	case !t.isIP() && (t.weak || p.usesIP()):
		ips = g.resolve(ctx, t.host)
		if t.weak && len(ips) == 0 {
			return nil, ""
		}
	}
	for _, r := range p.block {
		if r.Enabled && blocks(r, t, ips) {
			return ips, r.Reason()
		}
	}
	if !p.restricted() || t.isLoopback() {
		return ips, ""
	}
	if t.isIP() {
		if rangeAllowed(p.allow, t.first, t.last) {
			return ips, ""
		}
		return ips, "不在任务允许(白名单)范围内"
	}
	if hostAllowed(p.allow, t.host) {
		return ips, ""
	}
	if len(ips) > 0 {
		all := true
		for _, ip := range ips {
			all = all && addrAllowed(p.allow, ip)
		}
		if all {
			return ips, ""
		}
	}
	return ips, "不在任务允许(白名单)范围内"
}

func blocks(r db.AssetInterceptRule, t Target, ips []netip.Addr) bool {
	if t.isIP() && !t.isSingle() {
		return rangeOverlaps(r, t.first, t.last)
	}
	var domains, addrs, urls []string
	if t.host != "" {
		domains = []string{t.host}
	}
	for _, ip := range ips {
		addrs = append(addrs, ip.String())
	}
	if t.url != "" {
		urls = []string{t.url}
	}
	_, _, hit := db.MatchAssetInterceptRules([]db.AssetInterceptRule{r}, domains, addrs, urls)
	return hit
}

// hostAllowed applies the allow rules at host granularity. URL rules contribute
// only their host: once a TLS tunnel is open the path is not visible here.
func hostAllowed(allow []db.AssetInterceptRule, host string) bool {
	for _, r := range allow {
		if !r.Enabled {
			continue
		}
		switch r.Kind {
		case "exact_domain":
			if strings.EqualFold(strings.TrimSpace(r.Pattern), host) {
				return true
			}
		case "fuzzy_domain":
			if db.AllowDomainMatch(r.Pattern, host) {
				return true
			}
		case "exact_url":
			if h := db.AllowURLHost(r.Pattern); h != "" && h == host {
				return true
			}
		case "fuzzy_url":
			if h := db.AllowURLHost(r.Pattern); h != "" && db.AllowDomainMatch(h, host) {
				return true
			}
		}
	}
	return false
}

func addrAllowed(allow []db.AssetInterceptRule, ip netip.Addr) bool {
	s := ip.String()
	for _, r := range allow {
		if !r.Enabled {
			continue
		}
		p := strings.TrimSpace(r.Pattern)
		switch r.Kind {
		case "exact_ip":
			if a, err := netip.ParseAddr(p); err == nil && a.Unmap() == ip {
				return true
			}
		case "fuzzy_ip":
			if db.AllowIPMatch(p, s) {
				return true
			}
		case "cidr":
			if pr, err := netip.ParsePrefix(p); err == nil && pr.Contains(ip) {
				return true
			}
		case "exact_url", "fuzzy_url":
			if db.AllowURLHost(p) == s {
				return true
			}
		}
	}
	return false
}

func rangeAllowed(allow []db.AssetInterceptRule, first, last netip.Addr) bool {
	for _, r := range allow {
		if !r.Enabled || r.Kind != "cidr" {
			continue
		}
		if pr, err := netip.ParsePrefix(strings.TrimSpace(r.Pattern)); err == nil && pr.Contains(first) && pr.Contains(last) {
			return true
		}
	}
	n := 0
	for ip := first; ip.IsValid() && ip.Compare(last) <= 0; ip = ip.Next() {
		if n++; n > maxRange || !addrAllowed(allow, ip) {
			return false
		}
	}
	return n > 0
}

func rangeOverlaps(r db.AssetInterceptRule, first, last netip.Addr) bool {
	p := strings.TrimSpace(r.Pattern)
	var lo, hi netip.Addr
	switch r.Kind {
	case "exact_ip":
		a, err := netip.ParseAddr(p)
		if err != nil {
			return false
		}
		lo, hi = a.Unmap(), a.Unmap()
	case "cidr":
		pr, err := netip.ParsePrefix(p)
		if err != nil {
			return false
		}
		lo, hi = prefixRange(pr)
	case "fuzzy_ip": // "10.0.0." style; other fuzzy shapes have no range form
		octets := strings.Split(strings.TrimSuffix(p, "."), ".")
		for len(octets) < 4 {
			octets = append(octets, "*")
		}
		var ok bool
		if lo, hi, ok = parseOctetRange(strings.Join(octets, ".")); !ok {
			return false
		}
	default:
		return false
	}
	return lo.Is4() == first.Is4() && lo.Compare(last) <= 0 && first.Compare(hi) <= 0
}

func prefixRange(p netip.Prefix) (first, last netip.Addr) {
	p = p.Masked()
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	last, _ = netip.AddrFromSlice(b)
	return p.Addr(), last
}

func (g *Gate) resolve(ctx context.Context, host string) []netip.Addr {
	g.mu.Lock()
	c, ok := g.dns[host]
	g.mu.Unlock()
	if ok && time.Since(c.at) < dnsTTL {
		return c.ips
	}
	ctx, cancel := context.WithTimeout(ctx, dnsTimeout)
	defer cancel()
	found, err := g.lookup(ctx, host)
	if err != nil {
		return nil // not cached: a transient failure must not stick
	}
	ips := make([]netip.Addr, 0, len(found))
	for _, ip := range found {
		ips = append(ips, ip.Unmap().WithZone(""))
	}
	g.mu.Lock()
	if len(g.dns) > 10000 {
		g.dns = map[string]cachedDNS{}
	}
	g.dns[host] = cachedDNS{ips, time.Now()}
	g.mu.Unlock()
	return ips
}

// --- target parsing ---

var reScheme = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*$`)

// parseTarget reads a command-line token or URL as a connection target. It
// returns false for anything that is not recognisably a host: flags, ports,
// file names, key=value pairs.
func parseTarget(tok string) (Target, bool) {
	raw := tok
	tok = strings.TrimSpace(tok)
	t := Target{raw: raw}
	// Not url.Parse: raw payload characters after the host would make it fail, and
	// must not hide where the request goes.
	if i := strings.Index(tok, "://"); i > 0 && reScheme.MatchString(tok[:i]) {
		t.url = tok
		return t.withHost(authorityHost(tok[i+3:]))
	}
	if tok == "" || strings.ContainsAny(tok, " \t\n\"'<>{}()$`\\") {
		return Target{}, false
	}
	if a, err := netip.ParseAddr(tok); err == nil {
		return t.withHost(a.String())
	}
	if p, err := netip.ParsePrefix(tok); err == nil {
		t.first, t.last = prefixRange(p)
		return t, true
	}
	if first, last, ok := parseOctetRange(tok); ok {
		t.first, t.last = first, last
		return t, true
	}
	if i := strings.IndexByte(tok, '/'); i > 0 {
		// host/24 scans the network around a name; host/path is a schemeless URL.
		if n, err := strconv.Atoi(tok[i+1:]); err == nil && n < 32 {
			return Target{raw: raw, host: "\x00"}, true
		}
	}
	host := authorityHost(tok)
	if host == "" {
		return Target{}, false
	}
	return t.withHost(host)
}

// authorityHost extracts the host from "user:pw@host:port/path?query".
func authorityHost(s string) string {
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		s = s[i+1:]
	}
	if strings.HasPrefix(s, "[") {
		if i := strings.IndexByte(s, ']'); i > 0 {
			return s[1:i]
		}
		return ""
	}
	if i := strings.IndexByte(s, ':'); i >= 0 {
		if _, err := strconv.Atoi(s[i+1:]); err != nil && s[i+1:] != "" {
			return ""
		}
		s = s[:i]
	}
	return s
}

func (t Target) withHost(host string) (Target, bool) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if a, err := netip.ParseAddr(host); err == nil {
		a = a.Unmap().WithZone("")
		t.first, t.last = a, a
		return t, true
	}
	if a, ok := parseLegacyIPv4(host); ok {
		t.first, t.last = a, a
		return t, true
	}
	if host == "" || len(host) > 253 {
		return Target{}, false
	}
	for _, c := range host {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c > 127) {
			return Target{}, false
		}
	}
	t.host = host
	return t, true
}

// parseLegacyIPv4 accepts the inet_aton spellings most tools still resolve
// (127.1, 0x7f000001, 2130706433), so an address cannot be disguised as a name.
func parseLegacyIPv4(s string) (netip.Addr, bool) {
	parts := strings.Split(s, ".")
	if len(parts) > 4 {
		return netip.Addr{}, false
	}
	var v uint64
	for i, p := range parts {
		n, err := strconv.ParseUint(p, 0, 32)
		if err != nil || strings.Contains(p, "_") {
			return netip.Addr{}, false
		}
		if i == len(parts)-1 {
			if n >= 1<<(8*(5-len(parts))) {
				return netip.Addr{}, false
			}
			v |= n
		} else {
			if n > 255 {
				return netip.Addr{}, false
			}
			v |= n << (8 * (3 - i))
		}
	}
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}), true
}

// parseOctetRange reads nmap-style ranges (10.0.0-3.1,5 / 10.0.0.*) as the span
// from their lowest to highest address.
func parseOctetRange(s string) (first, last netip.Addr, ok bool) {
	octets := strings.Split(s, ".")
	if len(octets) != 4 || !strings.ContainsAny(s, "-,*") {
		return first, last, false
	}
	var lo, hi [4]byte
	for i, o := range octets {
		min, max := 255, 0
		for _, part := range strings.Split(o, ",") {
			a, b, dash := strings.Cut(part, "-")
			if part == "*" {
				a, b, dash = "0", "255", true
			}
			if dash && a == "" {
				a = "0"
			}
			if dash && b == "" {
				b = "255"
			}
			if !dash {
				b = a
			}
			x, err1 := strconv.Atoi(a)
			y, err2 := strconv.Atoi(b)
			if err1 != nil || err2 != nil || x < 0 || y > 255 || x > y {
				return first, last, false
			}
			if x < min {
				min = x
			}
			if y > max {
				max = y
			}
		}
		lo[i], hi[i] = byte(min), byte(max)
	}
	return netip.AddrFrom4(lo), netip.AddrFrom4(hi), true
}

// --- entry points ---

// CheckTool returns why a tool call may not run, or "" when it may. Tools without
// a recognisable destination in their input pass; their traffic is still subject
// to the gate proxy where they use it.
func (g *Gate) CheckTool(ctx context.Context, tool string, input json.RawMessage) string {
	if tool == "ExecuteExtraTool" { // invoker for deferred tools: judge the real one
		var in struct {
			Name   string          `json:"tool_name"`
			Params json.RawMessage `json:"params"`
		}
		if json.Unmarshal(input, &in) == nil && in.Name != "" {
			tool, input = in.Name, in.Params
		}
	}
	var in struct {
		Command any `json:"command"`
		Text    any `json:"text"`
		URL     any `json:"url"`
	}
	_ = json.Unmarshal(input, &in)
	tasks := TasksFrom(ctx)
	if s, _ := in.Command.(string); s != "" {
		return g.CheckCommand(ctx, tasks, s)
	}
	if s, _ := in.Text.(string); s != "" && tool == "shell_send" {
		return g.CheckCommand(ctx, tasks, s)
	}
	if s, _ := in.URL.(string); s != "" && (tool == "WebFetch" || strings.Contains(tool, "browser_")) {
		if tool != "WebFetch" && !strings.Contains(s, "//") { // about:blank, file paths
			return ""
		}
		return g.CheckURL(ctx, tasks, s)
	}
	return ""
}

// CheckURL returns why a URL may not be requested, or "" when it may.
func (g *Gate) CheckURL(ctx context.Context, tasks []int64, rawURL string) string {
	p, err := g.policy(tasks)
	if err != nil {
		return ruleLoadFailed(err)
	}
	t, ok := parseTarget(rawURL)
	if !ok {
		if p.restricted() {
			return fmt.Sprintf("无法从 %q 解析出目标主机", rawURL)
		}
		return ""
	}
	return g.explain(ctx, p, t)
}

func (g *Gate) explain(ctx context.Context, p policy, t Target) string {
	if _, reason := g.check(ctx, p, t); reason != "" {
		return fmt.Sprintf("目标 %s %s", strings.ReplaceAll(t.raw, "\x00", "?"), reason)
	}
	return ""
}

func ruleLoadFailed(err error) string {
	return "范围规则读取失败，已按禁止处理：" + err.Error()
}

// logDenied records a refused connection once a minute per task and host.
func (g *Gate) logDenied(key, host, reason string) {
	id := key + "|" + host
	g.mu.Lock()
	last, seen := g.denied[id]
	fresh := !seen || time.Since(last) > time.Minute
	if fresh {
		if len(g.denied) > 10000 {
			g.denied = map[string]time.Time{}
		}
		g.denied[id] = time.Now()
	}
	g.mu.Unlock()
	if fresh {
		log.Printf("[scope] 任务[%s] 对 %s 的连接已拦截：%s", key, host, reason)
	}
}
