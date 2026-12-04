package machine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestPublic(t *testing.T) {
	for s, want := range map[string]bool{
		"203.0.113.5": true, "2001:db8::1": true, "::ffff:198.51.100.7": true,
		"10.0.0.1": false, "172.16.0.1": false, "192.168.1.1": false, "100.64.0.1": false, "127.0.0.1": false,
		"169.254.1.1": false, "fe80::1": false, "fd00::1": false, "::1": false, "224.0.0.1": false, "0.0.0.0": false,
	} {
		if got := public(netip.MustParseAddr(s)); got != want {
			t.Errorf("%s: %v", s, got)
		}
	}
}

// ipPanel 假面板：/machine/ip 返回 ip()，/machine/config 记下参数。
func ipPanel(t *testing.T, ip func() (int, string)) (*httptest.Server, func() url.Values) {
	t.Helper()
	var (
		mu   sync.Mutex
		last url.Values
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer gvm_abc" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch r.URL.Path {
		case "/api/v2/server/machine/ip":
			code, v := ip()
			w.WriteHeader(code)
			_, _ = w.Write([]byte(`{"ip":"` + v + `"}`))
		case "/api/v2/server/machine/config":
			mu.Lock()
			last = r.URL.Query()
			mu.Unlock()
			_, _ = w.Write([]byte(`{"machine_id":7,"nodes":[]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func() url.Values { mu.Lock(); defer mu.Unlock(); return last }
}

func TestEgress(t *testing.T) {
	ctx := context.Background()
	answer := atomic.Value{}
	srv, _ := ipPanel(t, func() (int, string) { return http.StatusOK, answer.Load().(string) })
	answer.Store("203.0.113.5")
	if ip, err := egress(ctx, srv.URL, "gvm_abc", "tcp4"); err != nil || ip.String() != "203.0.113.5" {
		t.Fatalf("tcp4: %v %v", ip, err)
	}
	// httptest 只监听 127.0.0.1，强制 tcp6 连不上。
	if _, err := egress(ctx, srv.URL, "gvm_abc", "tcp6"); err == nil {
		t.Fatal("强制 IPv6 时不应连上只有 IPv4 的面板")
	}
	for _, bad := range []string{"10.0.0.1", "2001:db8::1", "abc"} {
		answer.Store(bad)
		if ip, err := egress(ctx, srv.URL, "gvm_abc", "tcp4"); err == nil {
			t.Errorf("面板回 %s 时应报错，拿到 %v", bad, ip)
		}
	}
	answer.Store("203.0.113.5")
	if _, err := egress(ctx, srv.URL, "gvm_bad", "tcp4"); err == nil {
		t.Fatal("Token 不对时应报错")
	}
}

func TestFetchAddrs(t *testing.T) {
	var fail atomic.Bool
	srv, last := ipPanel(t, func() (int, string) {
		if fail.Load() {
			return http.StatusBadGateway, ""
		}
		return http.StatusOK, "203.0.113.5"
	})
	c := &Client{Cred: &Credential{Panel: srv.URL, Token: "gvm_abc", InstanceID: "i1"}, Version: "v1"}
	waitReady := func() {
		t.Helper()
		for i := 0; i < 200; i++ {
			c.addrs.mu.Lock()
			done := c.addrs.ready && !c.addrs.running
			c.addrs.mu.Unlock()
			if done {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatal("等不到本机地址")
	}
	ctx := context.Background()
	if _, _, err := c.Fetch(ctx); err != nil {
		t.Fatal(err)
	}
	if q := last(); q.Has("ipv4") || q.Has("ipv6") || q.Has("ips") {
		t.Fatalf("还没取到地址时不应带参数: %v", q)
	}
	waitReady()
	if _, _, err := c.Fetch(ctx); err != nil {
		t.Fatal(err)
	}
	q := last()
	if q.Get("ipv4") != "203.0.113.5" || !q.Has("ipv6") || q.Get("ipv6") != "" || !q.Has("ips") {
		t.Fatalf("取到地址后应带上: %v", q)
	}
	// 30 分钟内不重取；到时间后这次取失败，沿用上次的出口地址。
	c.addrs.mu.Lock()
	at := c.addrs.at
	c.addrs.mu.Unlock()
	fail.Store(true)
	if _, ok := c.addrs.get(srv.URL, "gvm_abc", at.Add(addrEvery-time.Second)); !ok {
		t.Fatal("应该已经取过")
	}
	c.addrs.mu.Lock()
	running := c.addrs.running
	c.addrs.mu.Unlock()
	if running {
		t.Fatal("没到时间不应重取")
	}
	c.addrs.get(srv.URL, "gvm_abc", at.Add(addrEvery))
	waitReady()
	if _, _, err := c.Fetch(ctx); err != nil {
		t.Fatal(err)
	}
	if q := last(); q.Get("ipv4") != "203.0.113.5" {
		t.Fatalf("取失败时应沿用上次的出口地址: %v", q)
	}
}

func TestInet6Skip(t *testing.T) {
	content := `20010db8000000000000000000000001 02 40 00 80     eth0
20010db8000000001035f766429e0bb8 02 40 00 01     eth0
20010db8000000000000000000000002 02 40 00 a0     eth0
20010db8000000000000000000000003 02 40 00 c8     eth0
fe800000000000000000000000000001 02 40 20 80     eth0
bad line
`
	skip := inet6Skip(content)
	want := map[string]bool{"2001:db8::1": false, "2001:db8::1035:f766:429e:bb8": true, "2001:db8::2": true, "2001:db8::3": true}
	for s, w := range want {
		if skip[netip.MustParseAddr(s)] != w {
			t.Errorf("%s: 应为 %v", s, w)
		}
	}
	if len(skip) != 3 {
		t.Fatalf("应跳过 3 个: %v", skip)
	}
}
