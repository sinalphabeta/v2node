package node

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	panel "github.com/wyx2685/v2node/api/v2board"
	"github.com/wyx2685/v2node/common/format"
	"github.com/wyx2685/v2node/conf"
	"github.com/wyx2685/v2node/core"
	"github.com/wyx2685/v2node/limiter"
)

// 节点上最后一个可用用户流量用完、到期或被封时，面板下发空名单，节点要把这个用户删掉。
func TestLastUserRemovedOnEmptyList(t *testing.T) {
	const (
		u1 = "11111111-1111-4111-8111-111111111111"
		u2 = "22222222-2222-4222-8222-222222222222"
	)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	var mu sync.Mutex
	users, status := []string{u1, u2}, http.StatusOK
	set := func(s int, list ...string) {
		mu.Lock()
		defer mu.Unlock()
		status, users = s, list
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/server/config":
			w.Header().Set("ETag", `"cfg"`)
			if r.Header.Get("If-None-Match") == `"cfg"` {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			_, _ = fmt.Fprintf(w, `{"protocol":"vless","listen_ip":"127.0.0.1","server_port":%d,"tls":0,"network":"tcp","base_config":{"push_interval":3600,"pull_interval":3600}}`, port)
		case "/api/v1/server/UniProxy/user":
			mu.Lock()
			defer mu.Unlock()
			if status != http.StatusOK {
				w.WriteHeader(status)
				_, _ = w.Write([]byte(`{"message":"error"}`))
				return
			}
			tag := fmt.Sprintf("%q", strings.Join(users, "+")+".")
			if r.Header.Get("If-None-Match") == tag {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", tag)
			items := make([]string, len(users))
			for i, u := range users {
				items[i] = fmt.Sprintf(`{"id":%c,"uuid":%q}`, u[0], u)
			}
			_, _ = fmt.Fprintf(w, `{"users":[%s]}`, strings.Join(items, ","))
		case "/api/v1/server/UniProxy/alivelist":
			_, _ = w.Write([]byte(`{"alive":{}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	nc := conf.NodeConfig{APIHost: srv.URL, NodeID: 1, Key: "tok"}
	client, err := panel.New(&nc)
	if err != nil {
		t.Fatal(err)
	}
	info, err := client.GetNodeInfo(ctx)
	if err != nil {
		t.Fatal(err)
	}
	limiter.Init()
	cc := conf.New()
	cc.NodeConfigs = []conf.NodeConfig{nc}
	x := core.New(cc)
	x.ReloadCh = make(chan struct{}, 1)
	if err := x.Start([]*panel.NodeInfo{info}); err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	c := NewController(client, &nc, info)
	if err := c.Start(x); err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	check := func(step string, want ...string) {
		t.Helper()
		if err := c.nodeInfoMonitor(ctx); err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		man, err := x.GetUserManager(c.tag)
		if err != nil {
			t.Fatal(err)
		}
		if n := man.GetUsersCount(ctx); n != int64(len(want)) {
			t.Fatalf("%s: 内核里有 %d 个用户，应为 %d", step, n, len(want))
		}
		for _, u := range want {
			if man.GetUser(ctx, format.UserTag(c.tag, u)) == nil {
				t.Fatalf("%s: 内核里没有用户 %s", step, u)
			}
		}
		if len(c.userList) != len(want) {
			t.Fatalf("%s: userList 有 %d 个，应为 %d", step, len(c.userList), len(want))
		}
	}

	check("没变化（304）", u1, u2)
	set(http.StatusOK, u1)
	check("少了一个", u1)
	set(http.StatusInternalServerError)
	check("面板出错时保留现有用户", u1)
	set(http.StatusOK)
	check("最后一个用户不可用")
	check("空名单之后没变化（304）")
	set(http.StatusOK, u1)
	check("续费后恢复", u1)
}
