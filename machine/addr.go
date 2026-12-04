package machine

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

const (
	// addrEvery 本机地址多久取一次（启动后第一次拉配置时先取一次）。
	addrEvery = 30 * time.Minute
	// maxLocal 网卡上的公网地址，IPv4、IPv6 各最多报几个。
	maxLocal = 8
)

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// Addrs 本机地址：V4、V6 是出口地址（只用 IPv4、只用 IPv6 请求面板，面板看到的来源地址），Local 是网卡上的公网地址。
type Addrs struct {
	V4, V6 string
	Local  []string
}

// addrProbe 定时取本机地址，结果随拉配置带给面板。
type addrProbe struct {
	mu      sync.Mutex
	cur     Addrs
	ready   bool // 至少取完过一次；之前拉配置不带地址参数，面板保留原值
	running bool
	at      time.Time
}

// public 只认公网地址：去掉回环、内网（含 fc00::/7）、运营商 NAT（100.64/10）、链路本地、组播和未指定地址。
func public(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsValid() && ip.Zone() == "" && ip.IsGlobalUnicast() && !ip.IsPrivate() && !cgnat.Contains(ip)
}

// egress 用指定的网络（tcp4 或 tcp6）请求面板的 /machine/ip，拿到这个栈的出口地址。不走代理环境变量。
func egress(ctx context.Context, panel, token, network string) (netip.Addr, error) {
	d := &net.Dialer{Timeout: 10 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return d.DialContext(ctx, network, addr)
		},
		TLSHandshakeTimeout: 10 * time.Second,
		DisableKeepAlives:   true,
		ForceAttemptHTTP2:   true,
	}
	defer tr.CloseIdleConnections()
	cl := &http.Client{Transport: tr, Timeout: 15 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, panel+"/api/v2/server/machine/ip", nil)
	if err != nil {
		return netip.Addr{}, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := cl.Do(req)
	if err != nil {
		return netip.Addr{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return netip.Addr{}, fmt.Errorf("面板返回 %d", resp.StatusCode)
	}
	var out struct {
		IP string `json:"ip"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<10)).Decode(&out); err != nil {
		return netip.Addr{}, err
	}
	ip, err := netip.ParseAddr(out.IP)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("面板返回的地址无法识别: %q", out.IP)
	}
	ip = ip.Unmap()
	if (network == "tcp4") != ip.Is4() || !public(ip) {
		return netip.Addr{}, fmt.Errorf("面板看到的不是公网 %s 地址: %s", network, ip)
	}
	return ip, nil
}

// inet6Skip 从 Linux 的 /proc/net/if_inet6 找出不该报的 IPv6 地址：临时地址（隐私扩展，定期更换）、
// 未通过或还在做重复地址检测的、已弃用的。每行：地址（32 位十六进制） 网卡序号 前缀长度 范围 标志 网卡名。
func inet6Skip(content string) map[netip.Addr]bool {
	const flags = 0x01 | 0x08 | 0x20 | 0x40 // IFA_F_TEMPORARY、IFA_F_DADFAILED、IFA_F_DEPRECATED、IFA_F_TENTATIVE
	out := map[netip.Addr]bool{}
	for _, line := range strings.Split(content, "\n") {
		f := strings.Fields(line)
		if len(f) < 6 || len(f[0]) != 32 {
			continue
		}
		b, err := hex.DecodeString(f[0])
		v, err2 := strconv.ParseUint(f[4], 16, 32)
		if err != nil || err2 != nil || v&flags == 0 {
			continue
		}
		out[netip.AddrFrom16([16]byte(b))] = true
	}
	return out
}

// localAddrs 已启用网卡上的公网地址，IPv4 在前，各最多 maxLocal 个。
func localAddrs() ([]string, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var skip map[netip.Addr]bool
	if b, err := os.ReadFile("/proc/net/if_inet6"); err == nil {
		skip = inet6Skip(string(b))
	}
	var v4, v6 []string
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		list, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range list {
			pfx, err := netip.ParsePrefix(a.String())
			if err != nil {
				continue
			}
			ip := pfx.Addr().Unmap()
			if !public(ip) || skip[ip] {
				continue
			}
			if s := ip.String(); ip.Is4() && len(v4) < maxLocal && !slices.Contains(v4, s) {
				v4 = append(v4, s)
			} else if ip.Is6() && len(v6) < maxLocal && !slices.Contains(v6, s) {
				v6 = append(v6, s)
			}
		}
	}
	return append(v4, v6...), nil
}

// get 返回当前地址；到时间了在后台重新取（不耽误这次拉配置）。ok 为 false 表示还没取完过一次。
func (p *addrProbe) get(panel, token string, now time.Time) (Addrs, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.running && (p.at.IsZero() || now.Sub(p.at) >= addrEvery) {
		p.running, p.at = true, now
		go p.refresh(panel, token)
	}
	return p.cur, p.ready
}

// refresh 取一次本机地址。某个栈这次没取到时沿用上次的值（从没取到就是空，比如纯 IPv6 的机器没有 IPv4）。
func (p *addrProbe) refresh(panel, token string) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var (
		wg     sync.WaitGroup
		v4, v6 netip.Addr
		e4, e6 error
	)
	wg.Add(2)
	go func() { defer wg.Done(); v4, e4 = egress(ctx, panel, token, "tcp4") }()
	go func() { defer wg.Done(); v6, e6 = egress(ctx, panel, token, "tcp6") }()
	local, el := localAddrs()
	wg.Wait()

	p.mu.Lock()
	defer p.mu.Unlock()
	prev := p.cur
	next := Addrs{V4: prev.V4, V6: prev.V6, Local: prev.Local}
	if e4 == nil {
		next.V4 = v4.String()
	}
	if e6 == nil {
		next.V6 = v6.String()
	}
	if el == nil {
		next.Local = local
	}
	p.cur, p.ready, p.running = next, true, false
	if next.V4 != prev.V4 || next.V6 != prev.V6 || !slices.Equal(next.Local, prev.Local) {
		f := log.Fields{}
		if e4 != nil {
			f["ipv4_err"] = e4.Error()
		}
		if e6 != nil {
			f["ipv6_err"] = e6.Error()
		}
		log.WithFields(f).Infof("本机地址：出口 IPv4 %s，出口 IPv6 %s，网卡公网地址 %s", orNone(next.V4), orNone(next.V6), orNone(strings.Join(next.Local, ", ")))
	}
}

func orNone(s string) string {
	if s == "" {
		return "无"
	}
	return s
}
