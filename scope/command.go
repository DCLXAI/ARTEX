package scope

import (
	"context"
	"net/netip"
	"path"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/net/publicsuffix"
	"mvdan.cc/sh/v3/syntax"
)

// This file finds out where a shell command is about to connect. It parses the
// command with a real shell parser and looks only at the arguments that known
// network tools treat as destinations, so payloads that merely mention a host
// (an SSRF parameter, a Referer, an XML namespace) are not mistaken for one.
//
// Tools that honour the proxy environment are additionally held by the gate
// proxy, so for them this check just produces an earlier, clearer refusal. For
// the rest it is the only check, and with an allowlist in force a destination
// that cannot be determined here (read from a file, stdin or a substitution) is
// refused rather than guessed.

// unknown stands for a part of a word whose value cannot be known statically.
const unknown = "\x00"

const (
	maxTargets = 4096
	maxDepth   = 5
)

type posMode int

const (
	posNone  posMode = iota // positionals are not targets
	posFirst                // only the first positional is (the rest: port, remote command)
	posAll
	posRemotePath // only host:path positionals (scp, rsync)
)

type toolSpec struct {
	pos posMode
	// env: honours HTTP(S)_PROXY, so the gate proxy covers it.
	env bool
	// getopt: single-letter flags may be bundled or carry an attached value.
	getopt bool
	// stdin: reads targets from standard input when piped into.
	stdin bool
	// loose: a bare positional may be something else, such as a database name.
	loose bool
	// remote: arguments after the first positional are a command for that host,
	// which can itself reach out (pivoting).
	remote bool

	target map[string]bool // value is a destination
	value  map[string]bool // value is something else
	list   map[string]bool // value names a file of destinations (or picks random ones)
	proxy  map[string]bool // value is a proxy to use
	direct map[string]bool // switches the environment proxy off
	follow map[string]bool // follows redirects
}

func set(s string) map[string]bool {
	m := map[string]bool{}
	for _, f := range strings.Fields(s) {
		m[f] = true
	}
	return m
}

var netTools = func() map[string]toolSpec {
	m := map[string]toolSpec{
		"nmap": {pos: posAll, getopt: true, list: set("-iL -iR"), target: set("-sI -b"),
			value: set("-p -oN -oX -oG -oA -oS --script --script-args --script-args-file --script-help -e -g --source-port -D -S --exclude --excludefile --exclude-ports --top-ports --port-ratio --min-rate --max-rate --max-retries --host-timeout --scan-delay --max-scan-delay --min-parallelism --max-parallelism --min-hostgroup --max-hostgroup --min-rtt-timeout --max-rtt-timeout --initial-rtt-timeout --dns-servers --data --data-string --data-length --ttl --mtu --stylesheet --datadir --version-intensity --spoof-mac --ip-options --scanflags --proxies --resume --stats-every")},
		"masscan": {pos: posAll, getopt: true, list: set("-iL --includefile -c --conf --resume"), target: set("--range --ranges"),
			value: set("-p --ports --rate --max-rate -oJ -oX -oL -oG -oB -oD -e --adapter --adapter-ip --adapter-port --adapter-mac --router-mac --excludefile --exclude --wait --retries --ttl --source-port --source-ip --shard --seed --top-ports --http-user-agent")},
		"rustscan": {target: set("-a --addresses")},
		"naabu":    {stdin: true, target: set("-host"), list: set("-l -list")},
		"nc":       {pos: posFirst, getopt: true, proxy: set("-x --proxy"), value: set("-p -s -w -e -c -X -q -i -g -G -o -m -T -I -O -P -V --source-port --wait --exec --sh-exec --lua-exec --ssl-cert --ssl-key --proxy-type --proxy-auth --output")},
		"telnet":   {pos: posFirst, getopt: true, value: set("-l -b -e -n -X -k -S")},
		"ssh":      {pos: posFirst, getopt: true, remote: true, target: set("-J -W"), value: set("-p -i -o -l -L -R -D -F -b -c -E -e -I -m -O -Q -S -w -B -P")},
		"scp":      {pos: posRemotePath, getopt: true, target: set("-J"), value: set("-P -i -o -F -c -l -S -D -X")},
		"rsync":    {pos: posRemotePath, value: set("-e --rsh --exclude --include --exclude-from --include-from --files-from --port --password-file")},
		"ftp":      {pos: posFirst, getopt: true, value: set("-P -q -r -s -T -N -o")},
		"ping":     {pos: posAll, getopt: true, value: set("-c -i -W -w -s -I -p -m -M -Q -S -t -l -F -T")},
		"hping3":   {pos: posAll, getopt: true, value: set("-c -i -s -p -a -t -d -E -I -o -w -k -M -L -N -H --baseport --destport --spoof --data --interface --count --interval")},
		"traceroute": {pos: posFirst, getopt: true,
			value: set("-f -m -N -p -t -w -q -i -s -M -O -g -z --mtu --port")},
		"hydra": {pos: posFirst, getopt: true, list: set("-M"),
			value: set("-l -L -p -P -C -t -T -s -w -W -c -o -b -x -e -m")},
		"medusa":       {getopt: true, target: set("-h"), list: set("-H")},
		"mysql":        {getopt: true, target: set("-h --host")},
		"psql":         {getopt: true, target: set("-h --host"), pos: posFirst, loose: true, value: set("-U -p -c -f -v -o -F -P -R -T -L --username --port --command --file")},
		"redis-cli":    {getopt: true, target: set("-h -u")},
		"mongosh":      {pos: posFirst, loose: true, target: set("--host"), value: set("--port -u -p --username --password --eval --authenticationDatabase -f --file")},
		"smbclient":    {pos: posFirst, getopt: true, target: set("-L -I"), value: set("-U -p -c -W -A -T -D -m -O -M")},
		"rpcclient":    {pos: posFirst, getopt: true, target: set("-I"), value: set("-U -c -W -A -p")},
		"crackmapexec": {pos: posAll, value: set("-u -p -d -H -x -X -M -o -t --port --shares")},
		"enum4linux":   {pos: posFirst, getopt: true, value: set("-u -p -d -w -k")},
		"snmpwalk":     {pos: posFirst, getopt: true, value: set("-v -c -l -u -a -A -x -X -n -t -r -O -m -M")},
		"rdesktop":     {pos: posFirst, getopt: true, value: set("-u -p -d -g -s -a -r")},
		"ldapsearch":   {getopt: true, target: set("-H -h")},
		"nikto":        {target: set("-h -host -url -u")},
		"nuclei":       {stdin: true, target: set("-u -target"), list: set("-l -list -resume"), proxy: set("-p -proxy")},
		"httpx":        {stdin: true, target: set("-u -target"), list: set("-l -list -rr -request"), proxy: set("-proxy -http-proxy")},
		"katana":       {stdin: true, target: set("-u -list"), proxy: set("-proxy")},
		"testssl":      {pos: posFirst, value: set("-t --starttls --openssl --file --logfile --jsonfile --csvfile --htmlfile")},
		"sslscan":      {pos: posAll, list: set("--targets")},
		"wafw00f":      {pos: posAll, list: set("-i --input-file"), proxy: set("-p --proxy"), value: set("-o -f -t --output --format --test")},

		"curl": {pos: posAll, env: true, getopt: true, target: set("--url"), list: set("-K --config"),
			proxy: set("-x --proxy --preproxy --socks5 --socks5-hostname --socks4 --socks4a"), direct: set("--noproxy"), follow: set("-L --location --location-trusted"),
			value: set("-H --header -d --data --data-raw --data-binary --data-ascii --data-urlencode --json -e --referer -A --user-agent -b --cookie -c --cookie-jar -F --form --form-string -o --output --output-dir -w --write-out -u --user -X --request -T --upload-file --resolve --connect-to -m --max-time --connect-timeout --retry --retry-delay --retry-max-time --cacert --capath -E --cert --key --cert-type --key-type --pass -r --range -C --continue-at -z --time-cond -D --dump-header --limit-rate -y -Y -t --interface --local-port --max-redirs --ciphers --tls-max --tls13-ciphers --unix-socket --abstract-unix-socket --dns-servers --trace --trace-ascii --stderr -U --proxy-user --proxy-header --oauth2-bearer --aws-sigv4 --url-query --variable --rate --max-filesize -P --ftp-port -Q --quote --proto --proto-default --parallel-max --keepalive-time --expect100-timeout --happy-eyeballs-timeout-ms --doh-url --hostpubmd5 --pinnedpubkey --request-target --service-name")},
		"wget": {pos: posAll, env: true, getopt: true, list: set("-i --input-file"), direct: set("--no-proxy"),
			value: set("-O --output-document -o --output-file -a --append-output -P --directory-prefix -U --user-agent --header --post-data --post-file --body-data --body-file --method -T --timeout --dns-timeout --connect-timeout --read-timeout -t --tries --waitretry -w --wait --referer --user --password --http-user --http-password -e --execute -A --accept -R --reject -D --domains --exclude-domains -I -X -Q --quota --limit-rate -l --level --load-cookies --save-cookies --ca-certificate --certificate --private-key --default-page -B --base --cut-dirs --bind-address")},
		"http":        {pos: posAll, env: true, proxy: set("--proxy"), value: set("-a --auth -A --auth-type -o --output -p --print -s --style --session --timeout --verify --cert --cert-key --max-redirects --pretty --boundary --raw")},
		"sqlmap":      {env: true, target: set("-u --url"), proxy: set("--proxy"), direct: set("--ignore-proxy")},
		"ffuf":        {env: true, target: set("-u"), proxy: set("-x -replay-proxy")},
		"gobuster":    {env: true, target: set("-u --url"), proxy: set("--proxy")},
		"feroxbuster": {env: true, target: set("-u --url"), proxy: set("-p --proxy")},
		"wpscan":      {env: true, target: set("--url"), proxy: set("--proxy")},
		"wfuzz":       {env: true, target: set("-u"), proxy: set("-p")},
	}
	for alias, name := range map[string]string{
		"ncat": "nc", "netcat": "nc", "nc.openbsd": "nc", "nc.traditional": "nc",
		"sftp": "scp", "lftp": "ftp", "tftp": "ftp",
		"ping6": "ping", "fping": "ping", "arping": "ping", "nping": "ping",
		"tracepath": "traceroute", "mtr": "traceroute", "tcptraceroute": "traceroute", "traceroute6": "traceroute",
		"ncrack": "crackmapexec", "netexec": "crackmapexec", "nxc": "crackmapexec", "cme": "crackmapexec",
		"mariadb": "mysql", "mysqldump": "mysql", "mysqladmin": "mysql", "pg_dump": "psql", "mongo": "mongosh", "mongodump": "mongosh",
		"snmpget": "snmpwalk", "snmpbulkwalk": "snmpwalk", "onesixtyone": "enum4linux", "enum4linux-ng": "enum4linux",
		"https": "http", "xh": "http", "xhs": "http", "testssl.sh": "testssl", "xfreerdp": "rdesktop",
	} {
		m[alias] = m[name]
	}
	return m
}()

// wrappers run another command given in their arguments. The value lists their
// flags that take a value.
var wrappers = map[string]map[string]bool{
	"sudo": set("-u -g -h -p -C -T -U -D -R"), "doas": set("-u -C"), "nohup": nil, "setsid": nil, "exec": set("-a"),
	"command": nil, "builtin": nil, "time": set("-f -o"), "nice": set("-n"), "ionice": set("-c -n"), "stdbuf": set("-i -o -e"),
	"unbuffer": nil, "proxychains": set("-f"), "proxychains4": set("-f"), "torsocks": nil, "tsocks": nil, "watch": set("-n"),
	"env": set("-u -C -S"), "timeout": set("-s -k"), "xargs": set("-I -n -P -d -L -s -a -E"), "strace": set("-e -o -p -s"),
}

var shells = set("bash sh zsh dash ash ksh su")

var proxyVars = set("http_proxy https_proxy all_proxy no_proxy")

func isProxyVar(name string) bool { return proxyVars[strings.ToLower(name)] }

// fileExts are suffixes that mark a dotted token as a file name, not a domain.
var fileExts = set("txt json jsonl xml html htm csv log conf cfg cnf yaml yml nse nmap gnmap pem key crt cer lst list out tmp bak old js css php asp aspx jsp sql db sqlite pcap pcapng gz tar tgz bz2 xz 7z rar png jpg jpeg gif svg pdf md py sh pl rb go rs c h zip exe dll so bin dat ini toml env dic wordlist rule ps1 bat war jar class")

var (
	reDevTCP = regexp.MustCompile(`/dev/(?:tcp|udp)/([^/\s"']+)/`)
	reRHosts = regexp.MustCompile(`(?i)\bsetg?\s+(?:RHOSTS?|TARGETS?)\s+([^;\n"']+)`)
	reSocat  = regexp.MustCompile(`(?i)^(?:tcp|tcp4|tcp6|udp|udp4|udp6|openssl|ssl|sctp|socks4|socks4a|socks5|proxy)(?:-connect)?:(\[[^\]]+\]|[^:,]+)`)
)

type arg struct {
	vals   []string // every value the word may take; unknown parts are \x00
	quoted bool
}

func (a arg) first() string {
	if len(a.vals) == 0 {
		return unknown
	}
	return a.vals[0]
}

func lit(s string) arg { return arg{vals: []string{s}} }

type analyzer struct {
	gateAddr string // this run's gate proxy, host:port
	vars     map[string][]string
	targets  []Target
	// unresolved explains why a destination could not be determined.
	unresolved string
	// tampered names the proxy variable the command overrides or clears.
	tampered string
	depth    int
}

// CheckCommand returns why a shell command may not run, or "" when it may.
func (g *Gate) CheckCommand(ctx context.Context, tasks []int64, command string) string {
	p, err := g.policy(tasks)
	if err != nil {
		return ruleLoadFailed(err)
	}
	a := &analyzer{gateAddr: g.boundAddr(tasks), vars: map[string][]string{}}
	a.script(command)
	seen := map[string]bool{}
	for _, t := range a.targets {
		id := t.raw
		if seen[id] {
			continue
		}
		seen[id] = true
		if reason := g.explain(ctx, p, t); reason != "" {
			return reason
		}
	}
	if p.restricted() {
		if a.tampered != "" {
			return "命令改写或清空了平台代理设置（" + a.tampered + "），会绕过任务范围检查。请保留平台注入的代理环境变量"
		}
		if a.unresolved != "" {
			return a.unresolved
		}
	}
	return ""
}

func (a *analyzer) add(t Target) {
	if len(a.targets) < maxTargets {
		a.targets = append(a.targets, t)
	} else {
		a.unknownTarget("目标过多")
	}
}

func (a *analyzer) unknownTarget(why string) {
	if a.unresolved == "" {
		a.unresolved = "本任务设有允许范围，但无法在执行前确认命令的连接目标（" + why + "）。请把目标直接写在命令里；支持代理的工具也可以显式指定 $HTTP_PROXY"
	}
}

func (a *analyzer) script(src string) {
	if a.depth++; a.depth > maxDepth {
		a.unknownTarget("命令嵌套过深")
		return
	}
	defer func() { a.depth-- }()

	for _, m := range reDevTCP.FindAllStringSubmatch(src, -1) {
		if strings.ContainsAny(m[1], "$`") {
			a.unknownTarget("/dev/tcp 目标来自变量")
		} else if t, ok := parseTarget(m[1]); ok {
			a.add(t)
		}
	}
	for _, m := range reRHosts.FindAllStringSubmatch(src, -1) {
		for _, f := range strings.FieldsFunc(m[1], func(r rune) bool { return r == ' ' || r == ',' }) {
			if strings.HasPrefix(f, "file:") {
				a.unknownTarget("RHOSTS 来自文件")
			} else if t, ok := parseTarget(f); ok {
				a.add(t)
			}
		}
	}

	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(src), "")
	if err != nil {
		// Not valid shell: REPL input sent to an interactive session, or a command
		// bash would reject too. Fall back to a plain split so that a stray quote
		// is not a way around the check.
		for _, line := range strings.FieldsFunc(src, func(r rune) bool { return strings.ContainsRune(";|&\n", r) }) {
			var args []arg
			for _, w := range strings.Fields(line) {
				args = append(args, lit(strings.Trim(w, `"'`)))
			}
			a.call(args, false, nil)
		}
		return
	}

	// Variables first, twice, so that one defined in terms of another resolves
	// regardless of where functions and loops place them.
	for range 2 {
		a.collectVars(f)
	}
	piped := map[syntax.Node]bool{}
	hdoc := map[syntax.Node]string{}
	syntax.Walk(f, func(n syntax.Node) bool {
		switch x := n.(type) {
		case *syntax.BinaryCmd:
			if x.Op == syntax.Pipe || x.Op == syntax.PipeAll {
				syntax.Walk(x.Y, func(m syntax.Node) bool {
					if c, ok := m.(*syntax.CallExpr); ok {
						piped[c] = true
					}
					return true
				})
			}
		case *syntax.Stmt:
			for _, r := range x.Redirs {
				switch r.Op {
				case syntax.RdrIn:
					piped[x.Cmd] = true
				case syntax.Hdoc, syntax.DashHdoc:
					if r.Hdoc != nil {
						hdoc[x.Cmd] = strings.Join(a.word(r.Hdoc).vals, "\n")
					}
				case syntax.WordHdoc:
					hdoc[x.Cmd] = strings.Join(a.word(r.Word).vals, "\n")
				}
			}
		case *syntax.DeclClause:
			for _, as := range x.Args {
				a.checkProxyAssign(as)
			}
		case *syntax.CallExpr:
			for _, as := range x.Assigns {
				a.checkProxyAssign(as)
			}
			var args []arg
			for _, w := range x.Args {
				args = append(args, a.words(w)...)
			}
			var in *string
			if s, ok := hdoc[x]; ok {
				in = &s
			}
			a.call(args, piped[x], in)
		}
		return true
	})
}

func (a *analyzer) collectVars(f *syntax.File) {
	assign := func(name string, vals []string) {
		have := map[string]bool{}
		for _, v := range a.vars[name] {
			have[v] = true
		}
		for _, v := range vals {
			if !have[v] && len(a.vars[name]) < maxTargets {
				have[v] = true
				a.vars[name] = append(a.vars[name], v)
			}
		}
	}
	syntax.Walk(f, func(n syntax.Node) bool {
		switch x := n.(type) {
		case *syntax.Assign:
			if x.Name == nil || x.Naked {
				break
			}
			switch {
			case x.Array != nil:
				for _, e := range x.Array.Elems {
					if e.Value != nil {
						assign(x.Name.Value, a.word(e.Value).vals)
					}
				}
			case x.Append || x.Index != nil:
				assign(x.Name.Value, []string{unknown})
			case x.Value != nil:
				assign(x.Name.Value, a.word(x.Value).vals)
			}
		case *syntax.WordIter:
			for _, w := range x.Items {
				for _, v := range a.words(w) {
					assign(x.Name.Value, v.vals)
				}
			}
		case *syntax.CallExpr:
			if len(x.Args) > 1 && x.Args[0].Lit() == "read" {
				for _, w := range x.Args[1:] {
					if name := w.Lit(); name != "" && name[0] != '-' {
						assign(name, []string{unknown})
					}
				}
			}
		}
		return true
	})
}

func (a *analyzer) checkProxyAssign(as *syntax.Assign) {
	if as.Name == nil || as.Naked || !isProxyVar(as.Name.Value) {
		return
	}
	val := ""
	if as.Value != nil {
		val = a.word(as.Value).first()
	}
	if strings.EqualFold(as.Name.Value, "no_proxy") {
		for _, h := range strings.FieldsFunc(val, func(r rune) bool { return r == ',' || r == ' ' }) {
			if t, ok := parseTarget(h); !ok || !t.isLoopback() {
				a.tampered = as.Name.Value
			}
		}
		return
	}
	if !a.isGate(val) {
		a.tampered = as.Name.Value
	}
}

// isGate reports whether a proxy value is the platform's own proxy, either
// spelled out or taken from the environment.
func (a *analyzer) isGate(v string) bool {
	if name, ok := strings.CutPrefix(v, "\x01"); ok {
		return isProxyVar(name)
	}
	if i := strings.Index(v, "://"); i >= 0 {
		v = v[i+3:]
	}
	return a.gateAddr != "" && strings.TrimSuffix(v, "/") == a.gateAddr
}

// words expands one shell word into arguments, splitting an unquoted variable
// that holds several.
func (a *analyzer) words(w *syntax.Word) []arg {
	x := a.word(w)
	if x.quoted {
		return []arg{x}
	}
	split := false
	for _, v := range x.vals {
		split = split || strings.ContainsAny(v, " \t\n")
	}
	if !split {
		return []arg{x}
	}
	var out []arg
	for _, v := range x.vals {
		for _, f := range strings.Fields(v) {
			out = append(out, lit(f))
		}
	}
	return out
}

func (a *analyzer) word(w *syntax.Word) arg {
	if w == nil {
		return lit("")
	}
	quoted := false
	vals := []string{""}
	join := func(alts []string) {
		if len(vals)*len(alts) > maxTargets {
			alts = []string{unknown}
		}
		next := make([]string, 0, len(vals)*len(alts))
		for _, v := range vals {
			for _, alt := range alts {
				next = append(next, v+alt)
			}
		}
		vals = next
	}
	var parts func(ps []syntax.WordPart, inQuotes bool)
	parts = func(ps []syntax.WordPart, inQuotes bool) {
		for _, p := range ps {
			switch x := p.(type) {
			case *syntax.Lit:
				join([]string{unescape(x.Value, inQuotes)})
			case *syntax.SglQuoted:
				quoted = true
				join([]string{x.Value})
			case *syntax.DblQuoted:
				quoted = true
				parts(x.Parts, true)
			case *syntax.BraceExp:
				join(a.brace(x))
			case *syntax.ParamExp:
				join(a.param(x))
			default: // command substitution, arithmetic, globs
				join([]string{unknown})
			}
		}
	}
	c := &syntax.Word{Parts: append([]syntax.WordPart(nil), w.Parts...)}
	syntax.SplitBraces(c)
	parts(c.Parts, false)
	return arg{vals: vals, quoted: quoted}
}

func (a *analyzer) param(x *syntax.ParamExp) []string {
	if x.Param == nil || x.Excl || x.Length || x.Slice != nil || x.Repl != nil || x.Exp != nil {
		return []string{unknown}
	}
	name := x.Param.Value
	if v := a.vars[name]; len(v) > 0 {
		return v
	}
	if isProxyVar(name) {
		return []string{"\x01" + name}
	}
	return []string{unknown}
}

func (a *analyzer) brace(x *syntax.BraceExp) []string {
	if !x.Sequence {
		var out []string
		for _, e := range x.Elems {
			out = append(out, a.word(e).vals...)
		}
		return out
	}
	if len(x.Elems) != 2 {
		return []string{unknown}
	}
	lo, err1 := strconv.Atoi(x.Elems[0].Lit())
	hi, err2 := strconv.Atoi(x.Elems[1].Lit())
	if err1 != nil || err2 != nil {
		return []string{unknown}
	}
	if lo > hi {
		lo, hi = hi, lo
	}
	if hi-lo >= 256 {
		return []string{unknown}
	}
	var out []string
	for i := lo; i <= hi; i++ {
		out = append(out, strconv.Itoa(i))
	}
	return out
}

func unescape(s string, inQuotes bool) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && (!inQuotes || strings.IndexByte("$`\"\\\n", s[i+1]) >= 0) {
			if i++; s[i] == '\n' {
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// --- simple commands ---

func progName(s string) string { return strings.ToLower(path.Base(s)) }

func joinArgs(args []arg) string {
	parts := make([]string, len(args))
	for i, x := range args {
		parts[i] = x.first()
	}
	return strings.Join(parts, " ")
}

// call analyses one simple command. piped: its stdin comes from another command
// or a file; stdin: its literal here-document, if any.
func (a *analyzer) call(args []arg, piped bool, stdin *string) {
	args, piped = a.unwrap(args, piped)
	if len(args) == 0 {
		return
	}
	prog := progName(args[0].first())
	switch {
	case prog == "unset":
		for _, x := range args[1:] {
			if isProxyVar(x.first()) {
				a.tampered = x.first()
			}
		}
		return
	case prog == "eval":
		a.script(joinArgs(args[1:]))
		return
	case shells[prog]:
		for i := 1; i < len(args); i++ {
			f := args[i].first()
			if strings.HasPrefix(f, "-") && !strings.HasPrefix(f, "--") && strings.Contains(f, "c") && i+1 < len(args) {
				for _, v := range args[i+1].vals {
					a.script(v)
				}
				return
			}
		}
		if stdin != nil {
			a.script(*stdin)
		}
		return
	case prog == "socat":
		for _, x := range args[1:] {
			for _, v := range x.vals {
				if m := reSocat.FindStringSubmatch(v); m != nil {
					a.host(m[1], false)
				}
			}
		}
		return
	case prog == "openssl":
		if len(args) > 1 && args[1].first() == "s_client" {
			a.tool(toolSpec{pos: posFirst, target: set("-connect -host -proxy"), value: set("-port -servername -CAfile -CApath -cert -key -cipher -ciphersuites -starttls -alpn -verify -showcerts")}, args[2:], false, nil)
		}
		return
	}
	if spec, ok := netTools[prog]; ok {
		a.tool(spec, args[1:], piped, stdin)
	}
}

// unwrap strips prefixes such as sudo, timeout and xargs.
func (a *analyzer) unwrap(args []arg, piped bool) ([]arg, bool) {
	for len(args) > 0 {
		prog := progName(args[0].first())
		values, ok := wrappers[prog]
		if !ok {
			return args, piped
		}
		args = args[1:]
		placeholder := ""
		for len(args) > 0 {
			f := args[0].first()
			if name, val, isAssign := strings.Cut(f, "="); isAssign && !strings.HasPrefix(f, "-") && !strings.ContainsAny(name, "/:") {
				if isProxyVar(name) && !strings.EqualFold(name, "no_proxy") && !a.isGate(val) || strings.EqualFold(name, "no_proxy") && val != "" {
					a.tampered = name
				}
				args = args[1:]
				continue
			}
			if !strings.HasPrefix(f, "-") {
				break
			}
			args = args[1:]
			if prog == "env" && (f == "-" || f == "-i" || f == "--ignore-environment") {
				a.tampered = "env " + f
			}
			if name, ok := strings.CutPrefix(f, "--unset="); ok && prog == "env" && isProxyVar(name) {
				a.tampered = name
			}
			if f == "--" {
				break
			}
			if prog == "xargs" && strings.HasPrefix(f, "-I") && len(f) > 2 {
				placeholder = f[2:]
			}
			if values[f] && len(args) > 0 {
				v := args[0].first()
				if prog == "xargs" && f == "-I" {
					placeholder = v
				}
				if prog == "env" && f == "-u" && isProxyVar(v) {
					a.tampered = v
				}
				args = args[1:]
			}
		}
		switch prog {
		case "timeout":
			if len(args) > 0 {
				args = args[1:]
			}
		case "xargs":
			next := make([]arg, 0, len(args)+1)
			for _, x := range args {
				if placeholder != "" {
					x = arg{vals: []string{strings.ReplaceAll(x.first(), placeholder, unknown)}, quoted: x.quoted}
				}
				next = append(next, x)
			}
			if placeholder == "" && len(next) > 0 {
				next = append(next, lit(unknown))
			}
			args, piped = next, false
		}
	}
	return args, piped
}

// tool extracts the destinations of a known network tool.
func (a *analyzer) tool(spec toolSpec, args []arg, piped bool, stdin *string) {
	governed := spec.env // the gate proxy sees whatever this invocation connects to
	follows, listed := false, false
	var pending []string // values that could not be resolved
	found := 0
	take := func(x arg, afterFlag, explicit bool) {
		for _, v := range x.vals {
			switch a.token(v, explicit || spec.pos == posFirst && !spec.loose, afterFlag && !explicit) {
			case tokenTarget:
				found++
			case tokenUnknown:
				pending = append(pending, v)
			case tokenOther:
				// A destination flag given something that is not a host: many tools
				// accept a file of targets there.
				if explicit && v != "" {
					pending = append(pending, v)
				}
			}
		}
	}
	positionals := 0
	flags, afterFlag := true, false
	for i := 0; i < len(args); i++ {
		f := args[i].first()
		if !flags || !strings.HasPrefix(f, "-") || f == "-" {
			positionals++
			switch spec.pos {
			case posAll:
				take(args[i], afterFlag, false)
			case posFirst:
				if positionals == 1 {
					take(args[i], false, false)
					if spec.remote {
						if rest := args[i+1:]; len(rest) > 0 {
							a.script(joinArgs(rest))
						} else if stdin != nil {
							a.script(*stdin)
						}
						i = len(args)
					}
				}
			case posRemotePath:
				for _, v := range args[i].vals {
					if h, _, ok := strings.Cut(strings.TrimPrefix(v, "rsync://"), ":"); ok && !strings.Contains(h, "/") {
						take(lit(h), false, true)
					} else if strings.Contains(v, "://") {
						take(lit(v), false, true)
					}
				}
			}
			afterFlag = false
			continue
		}
		if f == "--" {
			flags = false
			continue
		}
		afterFlag = true
		name, val, attached := strings.Cut(f, "=")
		known := func(n string) bool {
			return spec.target[n] || spec.value[n] || spec.list[n] || spec.proxy[n] || spec.direct[n]
		}
		if !known(name) && spec.getopt && len(f) > 2 && f[1] != '-' {
			if spec.follow["-"+f[1:2]] || strings.ContainsRune(f[1:], 'L') && spec.follow["-L"] {
				follows = true
			}
			if known(f[:2]) {
				name, val, attached = f[:2], f[2:], true
			} else if last := "-" + f[len(f)-1:]; known(last) {
				name, attached = last, false
			}
		}
		follows = follows || spec.follow[name]
		next := func() arg {
			if attached {
				return lit(val)
			}
			if i+1 < len(args) {
				i++
				afterFlag = false
				return args[i]
			}
			return lit("")
		}
		switch {
		case spec.target[name]:
			take(next(), false, true)
		case spec.list[name]:
			listed = true
			next()
		case spec.proxy[name]:
			v := next()
			if a.isGate(v.first()) {
				governed = true
			} else {
				governed = false
				take(v, false, true)
			}
		case spec.direct[name]:
			governed = false
			if name == "--noproxy" {
				next()
			}
		case spec.value[name]:
			next()
		}
	}
	if governed {
		return
	}
	switch {
	case listed:
		a.unknownTarget("目标来自文件")
	case len(pending) > 0:
		a.unknownTarget("目标来自变量或命令替换")
	case spec.stdin && found == 0 && (piped || stdin != nil):
		a.unknownTarget("目标来自标准输入")
	case spec.env && follows:
		a.unknownTarget("绕过平台代理时不能跟随重定向")
	}
}

type tokenKind int

const (
	tokenOther tokenKind = iota
	tokenTarget
	tokenUnknown
)

// token classifies one candidate and records it if it is a destination.
// hostPosition: the tool always reads this argument as a host, so a bare word is
// one too. afterFlag: it follows a flag this package does not know, so it may be
// that flag's value.
func (a *analyzer) token(v string, hostPosition, afterFlag bool) tokenKind {
	if v == "" || strings.HasPrefix(v, "\x01") {
		return tokenOther
	}
	if strings.Contains(v, unknown) {
		return a.partial(v)
	}
	if n, err := strconv.ParseUint(v, 10, 64); err == nil && n <= 65535 { // a port or count
		return tokenOther
	}
	// user@host, and smbclient's //host/share
	if t, ok := parseTarget(strings.TrimPrefix(v, "//")); ok {
		if t.host != "" && t.url == "" {
			if !strings.Contains(t.host, ".") {
				t.weak = !hostPosition && t.host != unknown
			} else if ext := t.host[strings.LastIndexByte(t.host, '.')+1:]; fileExts[ext] && !strings.Contains(v, "/") {
				if _, icann := publicsuffix.PublicSuffix(t.host); !icann || afterFlag {
					return tokenOther
				}
			}
		}
		a.add(t)
		return tokenTarget
	}
	return tokenOther
}

func (a *analyzer) host(v string, hostPosition bool) { a.token(v, hostPosition, false) }

// partial handles a word that is only partly known. The host may still be
// determined (https://app.example.com/$id), bounded (10.0.0.$i, $sub.example.com)
// or not (http://$host/).
func (a *analyzer) partial(v string) tokenKind {
	host := v
	scheme := ""
	if i := strings.Index(v, "://"); i >= 0 {
		scheme, host = v[:i+3], v[i+3:]
	}
	if strings.Contains(scheme, unknown) {
		return tokenUnknown
	}
	if i := strings.IndexAny(host, "/?#"); i >= 0 {
		host = host[:i]
	}
	if i := strings.LastIndexByte(host, '@'); i >= 0 {
		host = host[i+1:]
	}
	if h, _, ok := strings.Cut(host, ":"); ok && !strings.HasPrefix(host, "[") {
		host = h
	}
	if !strings.Contains(host, unknown) {
		return a.token(scheme+host, true, false)
	}
	octets := strings.Split(host, ".")
	if len(octets) == 4 {
		lo, hi := make([]byte, 4), make([]byte, 4)
		numeric := true
		for i, o := range octets {
			if strings.Contains(o, unknown) {
				hi[i] = 255
			} else if n, err := strconv.ParseUint(o, 10, 8); err == nil {
				lo[i], hi[i] = byte(n), byte(n)
			} else {
				numeric = false
			}
		}
		if numeric && octets[0] != unknown {
			first, _ := netip.AddrFromSlice(lo)
			last, _ := netip.AddrFromSlice(hi)
			a.add(Target{raw: v, first: first, last: last})
			return tokenTarget
		}
	}
	// $sub.example.com: judge the fixed suffix through a placeholder label.
	if i := strings.LastIndex(host, unknown); i >= 0 {
		if rest := host[i+1:]; strings.HasPrefix(rest, ".") && strings.Count(rest, ".") >= 2 {
			if t, ok := (Target{raw: v}).withHost("placeholder" + rest); ok && !t.isIP() {
				a.add(t)
				return tokenTarget
			}
		}
	}
	return tokenUnknown
}
