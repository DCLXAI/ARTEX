package scope

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// Test servers listen on loopback, which an allowlist always permits, so these
// tests give them names that resolve there and judge the names.

func proxyClient(t *testing.T, proxy string, base *http.Client) *http.Client {
	t.Helper()
	u, err := url.Parse(proxy)
	if err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{}
	if base != nil {
		tr = base.Transport.(*http.Transport).Clone()
	}
	tr.Proxy = http.ProxyURL(u)
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
}

func portOf(rawURL string) string {
	u, _ := url.Parse(rawURL)
	return u.Port()
}

func get(t *testing.T, c *http.Client, url string) (int, string) {
	t.Helper()
	resp, err := c.Get(url)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// The IP rule makes the gate resolve names itself and dial what it resolved.
var localRules = &fakeRules{
	block: []db.AssetInterceptRule{rule("fuzzy_url", "/admin/delete"), rule("exact_ip", "192.0.2.1")},
	allow: []db.AssetInterceptRule{rule("fuzzy_domain", "corp.example")},
}

var localHosts = []string{"app.corp.example=127.0.0.1", "api.corp.example=127.0.0.1", "evil.test=127.0.0.1"}

func TestProxyEnforcesScope(t *testing.T) {
	hits := map[string]int{}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits[r.Host]++
		if r.URL.Path == "/leave" {
			http.Redirect(w, r, "http://evil.test:"+r.URL.Query().Get("p")+"/", http.StatusFound)
			return
		}
		b, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "%s %s %s", r.Method, r.URL, b)
	})
	plain := httptest.NewServer(h)
	defer plain.Close()
	secure := httptest.NewTLSServer(h)
	defer secure.Close()
	g := testGate(t, localRules, nil, localHosts...)
	proxy := g.ProxyURL(1)
	if proxy != g.ProxyURL(1) || proxy == g.ProxyURL(2) {
		t.Fatal("每个任务应有各自固定的代理地址")
	}
	c := proxyClient(t, proxy, nil)
	p, sp := portOf(plain.URL), portOf(secure.URL)

	if code, body := get(t, c, "http://app.corp.example:"+p+"/a?x=1"); code != 200 || !strings.Contains(body, "/a?x=1") {
		t.Fatalf("范围内 HTTP 应放行：%d %s", code, body)
	}
	// Same client connection, different approved host, with bodies of both framings.
	for _, body := range []io.Reader{strings.NewReader("fixed"), io.MultiReader(strings.NewReader("chun"), strings.NewReader("ked"))} {
		resp, err := c.Post("http://api.corp.example:"+p+"/b", "text/plain", body)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if s := string(got); !strings.HasSuffix(s, "fixed") && !strings.HasSuffix(s, "chunked") {
			t.Fatalf("请求体未完整转发：%q", s)
		}
	}
	if code, body := get(t, c, "http://evil.test:"+p+"/"); code != 403 || !strings.Contains(body, "非目标防御") {
		t.Fatalf("范围外 HTTP 应被拦截：%d %s", code, body)
	}
	if code, _ := get(t, c, "http://app.corp.example:"+p+"/leave?p="+p); code != 403 {
		t.Fatalf("跳转到范围外应被拦截：%d", code)
	}
	if code, _ := get(t, c, "http://app.corp.example:"+p+"/admin/delete?id=1"); code != 403 {
		t.Fatalf("URL 拦截规则应在明文 HTTP 上生效：%d", code)
	}

	tc := proxyClient(t, proxy, secure.Client())
	tc.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
	if code, body := get(t, tc, "https://app.corp.example:"+sp+"/s"); code != 200 {
		t.Fatalf("范围内 HTTPS 应放行：%d %s", code, body)
	}
	if code, msg := get(t, tc, "https://evil.test:"+sp+"/"); code != 0 || !strings.Contains(msg, "Out Of Scope") {
		t.Fatalf("范围外 CONNECT 应被拦截：%d %s", code, msg)
	}
	for host, n := range hits {
		if strings.HasPrefix(host, "evil.test") {
			t.Fatalf("范围外主机收到了 %d 个请求", n)
		}
	}
}

// What the agent wrote is what the target receives: a pentest depends on Host
// overrides, odd header spelling and unescaped paths.
func TestProxyForwardsBytesUnchanged(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		b := make([]byte, 4096)
		n, _ := c.Read(b)
		got <- string(b[:n])
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	}()
	g := testGate(t, localRules, nil, localHosts...)
	c, err := net.Dial("tcp", strings.TrimPrefix(g.ProxyURL(1), "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	addr := "app.corp.example:" + portOf("http://"+ln.Addr().String())
	fmt.Fprintf(c, "GET http://%s/a/../b?q=<'%%zz HTTP/1.1\r\nHost: internal-vhost\r\nx-oDd:  v\r\nProxy-Connection: keep-alive\r\n\r\n", addr)
	want := "GET /a/../b?q=<'%zz HTTP/1.1\r\nHost: internal-vhost\r\nx-oDd:  v\r\n\r\n"
	if s := <-got; s != want {
		t.Fatalf("目标收到\n%q\n期望\n%q", s, want)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("响应未返回：%v %v", resp, err)
	}
}

// A smuggled second request must not ride an approved connection through a shared
// upstream proxy to another host.
func TestProxyAmbiguousFramingStaysOnApprovedHost(t *testing.T) {
	var seen []string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.RequestURI)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer up.Close()
	g := testGate(t, localRules, func() string { return up.URL }, localHosts...)
	c, err := net.Dial("tcp", strings.TrimPrefix(g.ProxyURL(1), "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprint(c, "POST http://app.corp.example/ HTTP/1.1\r\nHost: app.corp.example\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET http://evil.test/ HTTP/1.1\r\nHost: evil.test\r\n\r\n")
	_, _ = io.ReadAll(c)
	for _, s := range seen {
		if strings.Contains(s, "evil.test") {
			t.Fatalf("上游收到了范围外请求：%v", seen)
		}
	}
}

// Rule edits apply to a proxy that is already in use.
func TestProxyFollowsRuleChanges(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer srv.Close()
	r := &fakeRules{}
	g := testGate(t, r, nil, localHosts...)
	r.block = []db.AssetInterceptRule{rule("exact_ip", "192.0.2.1")}
	c := proxyClient(t, g.ProxyURL(1), nil)
	u := "http://evil.test:" + portOf(srv.URL) + "/"
	if code, body := get(t, c, u); code != 200 {
		t.Fatalf("无白名单时应放行：%d %s", code, body)
	}
	r.allow = []db.AssetInterceptRule{rule("exact_domain", "app.corp.example")}
	time.Sleep(ruleTTL + 100*time.Millisecond)
	if code, _ := get(t, c, u); code != 403 {
		t.Fatalf("新增白名单后应拦截：%d", code)
	}
}

// Capture on: gate → recording MITM → target. Approved traffic is still recorded
// and refused traffic never reaches the recorder.
func TestProxyThroughRecorder(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	rec, err := traffic.Open(t.TempDir(), addr)
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Close()
	go func() { _ = rec.Start() }()
	for i := 0; ; i++ {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			break
		} else if i > 100 {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprintf(w, "hello %s", r.URL.Path) })
	plain := httptest.NewServer(h)
	defer plain.Close()
	secure := httptest.NewTLSServer(h)
	defer secure.Close()

	// The recorder resolves names itself, so use the loopback address here and
	// refuse by URL and by a name that is never dialled.
	g := testGate(t, localRules, rec.ProxyAddr)
	c := proxyClient(t, g.ProxyURL(1), secure.Client())
	c.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
	for _, u := range []string{plain.URL + "/one", plain.URL + "/two", secure.URL + "/three"} {
		if code, body := get(t, c, u); code != 200 || !strings.HasPrefix(body, "hello /") {
			t.Fatalf("%s：%d %s", u, code, body)
		}
	}
	if code, _ := get(t, c, "http://evil.test/"); code != 403 {
		t.Fatal("范围外请求应被拦截")
	}
	var n, evil int
	if err := rec.DB().QueryRow(`SELECT count(*), coalesce(sum(host LIKE '%evil%'),0) FROM exchanges`).Scan(&n, &evil); err != nil {
		t.Fatal(err)
	}
	if n != 3 || evil != 0 {
		t.Fatalf("应记录 3 条范围内流量，实际 %d 条（范围外 %d）", n, evil)
	}
}
