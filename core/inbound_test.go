package core

import (
	"context"
	"io"
	"net"
	"testing"

	panel "github.com/wyx2685/v2node/api/v2board"
	"github.com/xtls/xray-core/transport/internet"
)

// 节点改选项后会用同一个端口重建入站，所以按顺序切换，确认不会沿用上一次的设置。
func TestProxyProtocolOptional(t *testing.T) {
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := free.Addr().(*net.TCPAddr)
	_ = free.Close()

	for _, c := range []struct {
		settings string
		direct   bool // 不带 PROXY 头能不能连
	}{
		{`{"acceptProxyProtocol":true}`, false},
		{`{"acceptProxyProtocol":true,"proxyProtocolOptional":true}`, true},
		{`{"acceptProxyProtocol":true}`, false},
		{`{"acceptProxyProtocol":true,"proxyProtocolOptional":"true"}`, true},
		{`{"acceptProxyProtocol":true,"proxyProtocolOptional":false}`, false},
	} {
		_, err := buildInbound(&panel.NodeInfo{
			Type: "vless",
			Common: &panel.CommonNode{
				ListenIP:        "127.0.0.1",
				ServerPort:      addr.Port,
				Network:         "tcp",
				NetworkSettings: []byte(c.settings),
			},
		}, "test")
		if err != nil {
			t.Fatal(err)
		}
		l, err := internet.ListenSystem(context.Background(), addr, &internet.SocketConfig{AcceptProxyProtocol: true})
		if err != nil {
			t.Fatal(err)
		}
		client, err := net.Dial("tcp", addr.String())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = client.Write([]byte("hello"))
		_ = client.Close()
		conn, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(conn)
		if direct := err == nil && string(data) == "hello"; direct != c.direct {
			t.Errorf("%s：不带头能连 = %v，应该是 %v（%v）", c.settings, direct, c.direct, err)
		}
		_ = conn.Close()
		_ = l.Close()
	}
}
