package xlog

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/xtls/xray-core/common/errors"
	clog "github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
)

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if ok() {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatal("等待超时：" + what)
}

func access(email string) *clog.AccessMessage {
	return &clog.AccessMessage{
		From:   net.TCPDestination(net.ParseAddress("1.2.3.4"), 5678),
		To:     net.TCPDestination(net.DomainAddress("example.com"), 443),
		Status: clog.AccessAccepted,
		Email:  email,
	}
}

func captureLogrus(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	old := logrus.StandardLogger().Out
	logrus.SetOutput(&buf)
	t.Cleanup(func() { logrus.SetOutput(old) })
	return &buf
}

// 目录不存在时自动建；访问日志写进文件、600 权限、格式与 Xray 相同；运行日志不进访问日志。
func TestAccessLogWritesFile(t *testing.T) {
	m := &manager{}
	path := filepath.Join(t.TempDir(), "a", "b", "access.log")
	m.apply(Config{Level: "warning", ErrorPath: "none", Access: path})
	if m.h.access == nil || m.h.errLog != nil {
		t.Fatalf("处理器不符：%+v", m.h)
	}
	clog.Record(access("[p]-vless:89|uuid-1"))
	errors.LogWarning(t.Context(), "这条是运行日志")
	waitFor(t, "访问日志写入", func() bool {
		b, _ := os.ReadFile(path)
		return strings.Contains(string(b), "email: [p]-vless:89|uuid-1")
	})
	b, _ := os.ReadFile(path)
	if strings.Contains(string(b), "运行日志") || !strings.Contains(string(b), "from tcp:1.2.3.4:5678 accepted tcp:example.com:443") {
		t.Fatalf("内容不符：%q", b)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("权限 %v", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(filepath.Dir(path)); fi.Mode().Perm() != 0o755 {
		t.Fatalf("目录权限 %v", fi.Mode().Perm())
	}
}

// 满了切一片并 gzip，旧文件最多留 Backups 份。
func TestRotateKeepsBackups(t *testing.T) {
	dir := t.TempDir()
	w := newRotating(Config{Access: filepath.Join(dir, "access.log"), MaxMB: 1, Backups: 2})
	line := strings.Repeat("x", 1000)
	for i := 0; i < 4500; i++ { // 约 4.5MB，切 4 次
		_ = w.Write(line)
	}
	_ = w.Close()
	waitFor(t, "压缩并删掉多余的旧文件", func() bool {
		es, _ := os.ReadDir(dir)
		gz, plain := 0, 0
		for _, e := range es {
			switch {
			case e.Name() == "access.log":
			case strings.HasSuffix(e.Name(), ".log.gz"):
				gz++
			default:
				plain++
			}
		}
		return gz == 2 && plain == 0
	})
}

// 路径打不开时节点照常、不记访问日志，同一个错误只记一次；之后每次 Apply 重试，修好后恢复。
func TestAccessLogRetry(t *testing.T) {
	buf := captureLogrus(t)
	m := &manager{}
	path := filepath.Join(t.TempDir(), "access.log")
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}
	c := Config{Level: "warning", ErrorPath: "none", Access: path}
	m.apply(c)
	m.apply(c)
	if m.h.access != nil || strings.Count(buf.String(), "访问日志无法写入") != 1 || !strings.Contains(buf.String(), "这是一个目录") {
		t.Fatalf("失败处理不符：access=%v 日志=%q", m.h.access, buf.String())
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	m.apply(c)
	if m.h.access == nil || !strings.Contains(buf.String(), "访问日志已恢复写入") {
		t.Fatalf("没有恢复：%q", buf.String())
	}
}

// 只改级别时访问日志的处理器不重建；改访问日志设置时运行日志的不重建；设置没变时什么都不换。
func TestSwapOnlyChangedPart(t *testing.T) {
	m := &manager{}
	path := filepath.Join(t.TempDir(), "access.log")
	c := Config{Level: "info", ErrorPath: "none", Access: path}
	m.apply(c)
	h1 := m.h
	m.apply(c)
	if m.h != h1 {
		t.Fatal("设置没变却换了处理器")
	}
	c.Level = "debug"
	m.apply(c)
	if m.h.access != h1.access || m.h.level != clog.Severity_Debug {
		t.Fatal("只改级别却重建了访问日志")
	}
	c.ErrorPath = ""
	m.apply(c)
	e := m.h.errLog
	c.MaxMB = 10
	m.apply(c)
	if m.h.errLog != e || m.h.access == h1.access {
		t.Fatal("改访问日志设置时处理器替换不符")
	}
	c.Access = ""
	m.apply(c)
	if m.h.access != nil {
		t.Fatal("路径清空后应不记")
	}
}

func TestLevelNoneAndDefaults(t *testing.T) {
	m := &manager{}
	m.apply(Config{Level: "none", AccessConsole: true, MaxMB: 5000, Backups: -1})
	if m.h.errLog != nil || m.h.Severity() != clog.Severity_Unknown || m.h.access == nil {
		t.Fatal("none 只关运行日志，访问日志另管")
	}
	if m.cur.MaxMB != MaxMaxMB || m.cur.Backups != DefaultBackups || m.cur.Access != "" {
		t.Fatalf("规整不符：%+v", m.cur)
	}
	m.apply(Config{Level: "unknown"})
	if m.h.Severity() != clog.Severity_Warning || m.cur.MaxMB != DefaultMaxMB {
		t.Fatalf("默认不符：%v %+v", m.h.Severity(), m.cur)
	}
}
