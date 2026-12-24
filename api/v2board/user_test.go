package panel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/vmihailenco/msgpack/v5"

	"github.com/wyx2685/v2node/conf"
)

func TestGetUserListEmptyVsUnchanged(t *testing.T) {
	pack := func(v any) string {
		b, err := msgpack.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	const (
		js = "application/json"
		mp = "application/x-msgpack"
	)
	one := []map[string]any{{"id": 1, "uuid": "u1"}}

	for _, tc := range []struct {
		name    string
		status  int
		ctype   string
		body    string
		users   int
		isNil   bool
		wantErr bool
	}{
		{name: "304 没变化", status: 304, isNil: true},
		{name: "JSON 一个用户", status: 200, ctype: js, body: `{"users":[{"id":1,"uuid":"u1"}]}`, users: 1},
		{name: "JSON 空名单", status: 200, ctype: js, body: `{"users":[]}`},
		{name: "msgpack 一个用户", status: 200, ctype: mp, body: pack(map[string]any{"users": one}), users: 1},
		{name: "msgpack 空名单", status: 200, ctype: mp, body: pack(map[string]any{"users": []UserInfo{}})},

		{name: "JSON 没有 users", status: 200, ctype: js, body: `{"message":"x"}`, wantErr: true},
		{name: "JSON users 是 null", status: 200, ctype: js, body: `{"users":null}`, wantErr: true},
		{name: "JSON 截断", status: 200, ctype: js, body: `{"users":[`, wantErr: true},
		{name: "msgpack 没有 users", status: 200, ctype: mp, body: pack(map[string]any{"message": "x"}), wantErr: true},
		{name: "msgpack users 是 nil", status: 200, ctype: mp, body: pack(map[string]any{"users": nil}), wantErr: true},
		{name: "200 但没有内容", status: 200, ctype: js, wantErr: true},
		{name: "404", status: 404, ctype: js, body: `{"users":[]}`, wantErr: true},
		{name: "500", status: 500, ctype: js, body: `{"users":[]}`, wantErr: true},
		{name: "502 网页", status: 502, ctype: "text/html", body: `<html>Bad Gateway</html>`, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.ctype != "" {
					w.Header().Set("Content-Type", tc.ctype)
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			c, err := New(&conf.NodeConfig{APIHost: srv.URL, NodeID: 1, Key: "tok"})
			if err != nil {
				t.Fatal(err)
			}
			users, err := c.GetUserList(context.Background())
			if tc.wantErr {
				if err == nil {
					t.Fatalf("应返回错误，得到 %#v", users)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if (users == nil) != tc.isNil || len(users) != tc.users {
				t.Fatalf("结果不符: %#v", users)
			}
		})
	}
}
