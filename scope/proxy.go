package scope

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	netproxy "golang.org/x/net/proxy"
)

// The gate proxy is an HTTP forward proxy with one listener per task set. The
// listener's port identifies the task, so nothing needs to be added to requests
// and every client that understands HTTP_PROXY works, Chromium included.
//
// It checks each destination and then forwards bytes as they are, either to the
// configured upstream (normally the recording MITM) or straight to the target.
// Requests are deliberately not re-encoded: a pentest depends on odd headers,
// Host overrides and unescaped paths arriving as written.

const (
	maxHead     = 1 << 20
	dialTimeout = 30 * time.Second
	// deadProxy is handed out when a listener cannot be opened, so that requests
	// fail instead of going out unchecked.
	deadProxy = "127.0.0.1:1"
)

type gateProxy struct {
	g     *Gate
	tasks []int64
	key   string
	ln    net.Listener
}

// ProxyURL returns the gate proxy address for a run on the given tasks, starting
// it on first use. The address is stable until Close.
func (g *Gate) ProxyURL(tasks ...int64) string {
	tasks = normalizeTasks(tasks)
	key := tasksKey(tasks)
	g.mu.Lock()
	defer g.mu.Unlock()
	if p := g.proxies[key]; p != nil {
		return "http://" + p.ln.Addr().String()
	}
	if g.closed {
		return "http://" + deadProxy
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Printf("[scope] 任务[%s] 范围代理启动失败，该任务的 HTTP 请求将无法发出：%v", key, err)
		return "http://" + deadProxy
	}
	p := &gateProxy{g: g, tasks: tasks, key: key, ln: ln}
	g.proxies[key] = p
	go p.accept()
	return "http://" + ln.Addr().String()
}

// boundAddr is the gate proxy's host:port if it is running.
func (g *Gate) boundAddr(tasks []int64) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	if p := g.proxies[tasksKey(normalizeTasks(tasks))]; p != nil {
		return p.ln.Addr().String()
	}
	return ""
}

// Close stops all gate proxies.
func (g *Gate) Close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closed = true
	for k, p := range g.proxies {
		_ = p.ln.Close()
		delete(g.proxies, k)
	}
}

func (p *gateProxy) accept() {
	for {
		c, err := p.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond) // e.g. out of file descriptors
			continue
		}
		go p.serve(c)
	}
}

// allow checks a destination, answering the client itself when it is refused.
func (p *gateProxy) allow(ctx context.Context, c net.Conn, t Target) (ips []netip.Addr, ok bool) {
	pol, err := p.g.policy(p.tasks)
	reason := ""
	if err != nil {
		reason = ruleLoadFailed(err)
	} else if ips, reason = p.g.check(ctx, pol, t); reason != "" {
		reason = "目标 " + t.raw + " " + reason
	}
	if reason == "" {
		return ips, true
	}
	p.g.logDenied(p.key, t.raw, reason)
	reply(c, "403 Out Of Scope", "【ARTEX 平台管控·非目标防御】此连接被平台的任务范围限制拦截，请求未到达目标。原因："+reason+"。请勿尝试绕过。\n")
	return nil, false
}

func reply(c net.Conn, status, body string) {
	_, _ = fmt.Fprintf(c, "HTTP/1.1 %s\r\nX-Artex-Scope: gate\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", status, len(body), body)
}

// link is the upstream connection currently serving plain-HTTP requests.
type link struct {
	key  string
	conn net.Conn
	done chan struct{} // closed once the response stream has ended
	// detached: the proxy is moving on, so the end of this stream is not the end
	// of the client connection.
	detached chan struct{}
}

func (p *gateProxy) serve(c net.Conn) {
	defer c.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	br := bufio.NewReaderSize(c, 32<<10)
	var up *link
	drop := func() {
		if up != nil {
			close(up.detached)
			_ = up.conn.Close()
			<-up.done
			up = nil
		}
	}
	defer drop()

	for {
		h, err := readHead(br)
		if err != nil {
			return
		}
		if h.method == "CONNECT" {
			host, port, err := net.SplitHostPort(h.target)
			t, ok := Target{raw: h.target, url: "https://" + strings.TrimSuffix(h.target, ":443") + "/"}.withHost(host)
			if err != nil || !ok {
				reply(c, "400 Bad Request", "无效的 CONNECT 目标\n")
				return
			}
			ips, ok := p.allow(ctx, c, t)
			if !ok {
				return
			}
			conn, err := p.dial(ctx, host, port, ips)
			if err != nil {
				reply(c, "502 Bad Gateway", "连接目标失败："+err.Error()+"\n")
				return
			}
			if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
				_ = conn.Close()
				return
			}
			splice(c, br, conn)
			return
		}

		scheme, rest, abs := strings.Cut(h.target, "://")
		if !abs || !strings.EqualFold(scheme, "http") && !strings.EqualFold(scheme, "ws") {
			reply(c, "400 Bad Request", "这是代理端口，请以代理方式使用\n")
			return
		}
		authority, origin := rest, "/"
		if i := strings.IndexAny(rest, "/?#"); i >= 0 {
			authority, origin = rest[:i], rest[i:]
			if origin[0] != '/' {
				origin = "/" + origin
			}
		}
		t, ok := Target{raw: scheme + "://" + authority, url: h.target}.withHost(authorityHost(authority))
		if !ok {
			reply(c, "400 Bad Request", "无效的目标地址\n")
			return
		}
		ips, ok := p.allow(ctx, c, t)
		if !ok {
			return
		}
		host := t.host
		if host == "" {
			host = t.first.String()
		}
		port := "80"
		if i := strings.LastIndexByte(authority, ':'); i > strings.LastIndexByte(authority, ']') {
			if n, err := strconv.Atoi(authority[i+1:]); err == nil {
				port = strconv.Itoa(n)
			}
		}

		parent := parentProxy(p.g.upstream())
		viaHTTP := parent != nil && parent.Scheme != "socks5"
		// Requests whose end cannot be told reliably, and protocol upgrades, get a
		// connection of their own to the approved host: whatever follows on this
		// client connection then cannot reach anywhere else.
		if h.websocket || h.opaque || h.upgrade && !viaHTTP {
			conn, err := p.dial(ctx, host, port, ips)
			if err != nil {
				reply(c, "502 Bad Gateway", "连接目标失败："+err.Error()+"\n")
				return
			}
			drop()
			if _, err := conn.Write(h.bytes(origin, "")); err != nil {
				_ = conn.Close()
				return
			}
			splice(c, br, conn)
			return
		}

		key, line, auth := net.JoinHostPort(host, port), origin, ""
		if viaHTTP {
			key, line, auth = "proxy "+parent.String(), h.target, proxyAuth(parent)
		}
		if up != nil {
			select {
			case <-up.done:
				return // upstream closed; the client was closed with it
			default:
			}
			if up.key != key {
				drop()
			}
		}
		if up == nil {
			var conn net.Conn
			if viaHTTP {
				conn, err = dialProxy(ctx, parent)
			} else {
				conn, err = p.dial(ctx, host, port, ips)
			}
			if err != nil {
				reply(c, "502 Bad Gateway", "连接目标失败："+err.Error()+"\n")
				return
			}
			up = &link{key: key, conn: conn, done: make(chan struct{}), detached: make(chan struct{})}
			go func(l *link) {
				defer close(l.done)
				_, _ = io.Copy(c, l.conn)
				select {
				case <-l.detached:
				default:
					_ = c.Close()
				}
			}(up)
		}
		if _, err := up.conn.Write(h.bytes(line, auth)); err != nil {
			return
		}
		if err := h.copyBody(up.conn, br); err != nil {
			return
		}
	}
}

// splice relays both directions until either side is finished.
func splice(c net.Conn, br *bufio.Reader, conn net.Conn) {
	defer conn.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(c, conn)
		_ = c.Close()
	}()
	_, _ = io.Copy(conn, br)
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite() // half-close: the response may still be on its way
		select {
		case <-done:
		case <-time.After(time.Minute):
		}
	}
}

// --- request heads ---

type head struct {
	method, target, proto string
	lines                 [][]byte // header lines as received, without proxy headers
	length                int64    // body length; -1 = chunked
	websocket, upgrade    bool
	opaque                bool
}

func readHead(br *bufio.Reader) (*head, error) {
	h := &head{}
	size, first := 0, true
	hasLength := false
	for {
		line, err := br.ReadBytes('\n')
		if err != nil {
			return nil, err
		}
		if size += len(line); size > maxHead {
			return nil, errors.New("request head too large")
		}
		text := strings.TrimRight(string(line), "\r\n")
		if first {
			if text == "" { // tolerated between requests
				continue
			}
			first = false
			method, rest, ok := strings.Cut(text, " ")
			i := strings.LastIndexByte(rest, ' ')
			if !ok || i <= 0 {
				return nil, errors.New("malformed request line")
			}
			h.method, h.target, h.proto = method, rest[:i], rest[i+1:]
			continue
		}
		if text == "" {
			return h, nil
		}
		name, val, _ := strings.Cut(text, ":")
		val = strings.TrimSpace(val)
		switch strings.ToLower(name) {
		case "proxy-authorization", "proxy-connection":
			continue
		case "content-length":
			n, err := strconv.ParseInt(val, 10, 64)
			if err != nil || n < 0 || hasLength || h.length == -1 {
				h.opaque = true
			} else {
				h.length = n
			}
			hasLength = true
		case "transfer-encoding":
			if !strings.EqualFold(val, "chunked") || hasLength || h.length == -1 {
				h.opaque = true
			}
			h.length = -1
		case "upgrade":
			h.upgrade = true
			h.websocket = strings.EqualFold(val, "websocket")
		default:
			// Folded or oddly spelled framing headers: servers disagree on these,
			// which is the point of a smuggling test. Do not try to frame them.
			l := strings.ToLower(name)
			if text[0] == ' ' || text[0] == '\t' || strings.Contains(l, "transfer-encoding") || strings.Contains(l, "content-length") {
				h.opaque = true
			}
		}
		h.lines = append(h.lines, line)
	}
}

func (h *head) bytes(target, auth string) []byte {
	var b bytes.Buffer
	b.WriteString(h.method + " " + target + " " + h.proto + "\r\n")
	if auth != "" {
		b.WriteString("Proxy-Authorization: " + auth + "\r\n")
	}
	for _, l := range h.lines {
		b.Write(l)
	}
	b.WriteString("\r\n")
	return b.Bytes()
}

func (h *head) copyBody(w io.Writer, br *bufio.Reader) error {
	if h.length >= 0 {
		_, err := io.CopyN(w, br, h.length)
		return err
	}
	for {
		line, err := br.ReadBytes('\n')
		if err != nil {
			return err
		}
		if _, err := w.Write(line); err != nil {
			return err
		}
		size, _, _ := strings.Cut(strings.TrimSpace(string(line)), ";")
		n, err := strconv.ParseInt(strings.TrimSpace(size), 16, 63)
		if err != nil || n < 0 {
			return errors.New("malformed chunk")
		}
		if n == 0 {
			break
		}
		if _, err := io.CopyN(w, br, n+2); err != nil {
			return err
		}
	}
	for { // trailers
		line, err := br.ReadBytes('\n')
		if err != nil {
			return err
		}
		if _, err := w.Write(line); err != nil {
			return err
		}
		if len(bytes.TrimRight(line, "\r\n")) == 0 {
			return nil
		}
	}
}

// --- dialing ---

func parentProxy(raw string) *url.URL {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		// Misconfigured: fail the dial rather than silently going direct, which
		// would expose the real source address.
		return &url.URL{Scheme: "http", Host: deadProxy}
	}
	return u
}

func proxyAuth(u *url.URL) string {
	if u.User == nil {
		return ""
	}
	pw, _ := u.User.Password()
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(u.User.Username()+":"+pw))
}

func dialProxy(ctx context.Context, u *url.URL) (net.Conn, error) {
	addr := u.Host
	if u.Port() == "" {
		addr = net.JoinHostPort(u.Hostname(), map[string]string{"https": "443", "socks5": "1080"}[u.Scheme])
		if u.Scheme == "http" {
			addr = net.JoinHostPort(u.Hostname(), "80")
		}
	}
	d := &net.Dialer{Timeout: dialTimeout}
	if u.Scheme == "https" {
		return (&tls.Dialer{NetDialer: d, Config: &tls.Config{ServerName: u.Hostname()}}).DialContext(ctx, "tcp", addr)
	}
	return d.DialContext(ctx, "tcp", addr)
}

// dial opens a byte stream to the target through the upstream, if there is one.
func (p *gateProxy) dial(ctx context.Context, host, port string, ips []netip.Addr) (net.Conn, error) {
	addr := net.JoinHostPort(host, port)
	u := parentProxy(p.g.upstream())
	d := &net.Dialer{Timeout: dialTimeout}
	switch {
	case u == nil:
		if len(ips) == 0 {
			return d.DialContext(ctx, "tcp", addr)
		}
		var err error
		for _, ip := range ips { // only addresses that were checked
			var conn net.Conn
			if conn, err = d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port)); err == nil {
				return conn, nil
			}
		}
		return nil, err
	case u.Scheme == "socks5":
		var auth *netproxy.Auth
		if u.User != nil {
			pw, _ := u.User.Password()
			auth = &netproxy.Auth{User: u.User.Username(), Password: pw}
		}
		proxyAddr := u.Host
		if u.Port() == "" {
			proxyAddr = net.JoinHostPort(u.Hostname(), "1080")
		}
		s, err := netproxy.SOCKS5("tcp", proxyAddr, auth, d)
		if err != nil {
			return nil, err
		}
		return s.(netproxy.ContextDialer).DialContext(ctx, "tcp", addr)
	}
	conn, err := dialProxy(ctx, u)
	if err != nil {
		return nil, err
	}
	req := "CONNECT " + addr + " HTTP/1.1\r\nHost: " + addr + "\r\n"
	if a := proxyAuth(u); a != "" {
		req += "Proxy-Authorization: " + a + "\r\n"
	}
	_ = conn.SetDeadline(time.Now().Add(dialTimeout))
	if _, err := io.WriteString(conn, req+"\r\n"); err != nil {
		_ = conn.Close()
		return nil, err
	}
	// Byte by byte up to the blank line: anything after it belongs to the tunnel.
	var resp []byte
	for b := make([]byte, 1); !bytes.HasSuffix(resp, []byte("\r\n\r\n")); {
		if _, err := conn.Read(b); err != nil || len(resp) > maxHead {
			_ = conn.Close()
			return nil, fmt.Errorf("上游代理未完成 CONNECT：%v", err)
		}
		resp = append(resp, b[0])
	}
	_ = conn.SetDeadline(time.Time{})
	status, _, _ := strings.Cut(string(resp), "\r\n")
	if f := strings.Fields(status); len(f) < 2 || f[1] != "200" {
		_ = conn.Close()
		return nil, fmt.Errorf("上游代理拒绝 CONNECT：%s", status)
	}
	return conn, nil
}
