package dispatcher

import (
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/proxy/tuic"
	"github.com/xtls/xray-core/proxy/vless"
)

func tuicUser(email string) *protocol.MemoryUser {
	return &protocol.MemoryUser{Email: email, Account: &tuic.MemoryAccount{}}
}

// 用户被移出又加回来（流量重置、续费、解封）时，TUIC / AnyTLS 会话里还是旧的 MemoryUser，
// 新请求要能照常用；移出期间要拒绝。
func TestTrackLinkAfterUserReAdded(t *testing.T) {
	d := &DefaultDispatcher{}
	old := tuicUser("tag|uuid")
	d.RegisterUser(old)
	if _, ok := d.trackLink(old, buf.Discard, nil); !ok {
		t.Fatal("登记后的用户应该能用")
	}

	d.UnregisterUser(old.Email)
	if _, ok := d.trackLink(old, buf.Discard, nil); ok {
		t.Fatal("移出期间应该拒绝")
	}

	d.RegisterUser(tuicUser(old.Email))
	if _, ok := d.trackLink(old, buf.Discard, nil); !ok {
		t.Fatal("加回来以后，旧会话上的新请求应该能用")
	}

	if _, ok := d.trackLink(tuicUser("tag|other-uuid"), buf.Discard, nil); ok {
		t.Fatal("没登记的用户应该拒绝")
	}
}

// 其他协议由内核断开，不经过这里，一律放行。
func TestTrackLinkSkipsOtherProtocols(t *testing.T) {
	d := &DefaultDispatcher{}
	u := &protocol.MemoryUser{Email: "tag|uuid", Account: &vless.MemoryAccount{}}
	if _, ok := d.trackLink(u, buf.Discard, nil); !ok {
		t.Fatal("VLESS 用户不应被拦")
	}
}
