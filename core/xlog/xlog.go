// Package xlog 管理整个进程唯一的 Xray 日志处理器。
//
// Xray 的日志处理器是全局的：每个 Xray 实例的日志模块启动时都会把自己注册成全局处理器，最后建的生效；
// 它所在的节点被移除后，整机的 Xray 日志都会停掉。v2node 每个节点一个 Xray 实例，所以各实例不再带日志模块，
// 由这里统一注册一次。改日志级别或访问日志设置时只换掉处理器里对应的部分，不重启节点。
package xlog

import (
	"errors"
	"fmt"
	stdlog "log"
	"os"
	"path/filepath"
	"sync"

	"github.com/sirupsen/logrus"
	clog "github.com/xtls/xray-core/common/log"
	"gopkg.in/natefinch/lumberjack.v2"
)

const (
	DefaultMaxMB   = 50
	DefaultBackups = 3
	MaxMaxMB       = 1024
	MaxBackups     = 100
)

// Config 进程级的 Xray 日志设置。
type Config struct {
	// Level Xray 运行日志级别：debug、info、warning、error、none，其他按 warning。只管运行日志，不影响访问日志。
	Level string
	// ErrorPath 运行日志写到的文件，空为标准输出，none 为不记。
	ErrorPath string
	// Access 访问日志文件路径，空为不记。
	Access string
	// AccessConsole 访问日志写到标准输出（config.json 里 Log.Access 为空时，沿用 Xray 的行为）。
	AccessConsole bool
	// MaxMB 访问日志单个文件的大小上限（MB），满了切一片并 gzip。
	MaxMB int
	// Backups 切下来的旧文件最多保留几份。
	Backups int
}

func (c Config) normalized() Config {
	if c.MaxMB <= 0 {
		c.MaxMB = DefaultMaxMB
	}
	c.MaxMB = min(c.MaxMB, MaxMaxMB)
	if c.Backups <= 0 {
		c.Backups = DefaultBackups
	}
	c.Backups = min(c.Backups, MaxBackups)
	if c.AccessConsole {
		c.Access = ""
	}
	return c
}

func (c Config) sameError(o Config) bool { return c.Level == o.Level && c.ErrorPath == o.ErrorPath }

func (c Config) sameAccess(o Config) bool {
	return c.Access == o.Access && c.AccessConsole == o.AccessConsole && c.MaxMB == o.MaxMB && c.Backups == o.Backups
}

func severity(level string) (clog.Severity, bool) {
	switch level {
	case "debug":
		return clog.Severity_Debug, true
	case "info":
		return clog.Severity_Info, true
	case "error":
		return clog.Severity_Error, true
	case "none":
		return clog.Severity_Unknown, false
	default:
		return clog.Severity_Warning, true
	}
}

// handler 注册给 Xray 的全局处理器，每次设置变化时整体替换（字段不再修改）。
type handler struct {
	level  clog.Severity
	errLog clog.Handler
	access clog.Handler
}

func (h *handler) Handle(msg clog.Message) {
	switch m := msg.(type) {
	case *clog.AccessMessage:
		if h.access != nil {
			h.access.Handle(msg)
		}
	case *clog.GeneralMessage:
		if h.errLog != nil && m.Severity <= h.level {
			h.errLog.Handle(msg)
		}
	}
}

// Severity Xray 据此跳过不会输出的运行日志，省掉格式化。
func (h *handler) Severity() clog.Severity {
	if h.errLog == nil {
		return clog.Severity_Unknown
	}
	return h.level
}

type manager struct {
	mu      sync.Mutex
	inited  bool
	cur     Config
	h       *handler
	lastErr string
}

var std = &manager{}

// Apply 应用日志设置。设置没变、访问日志也没有处于打不开的状态时什么都不做；访问日志打不开时每次调用都重试，
// 同一个错误只记一次。节点机每次拉取配置、config.json 模式每次对账时调用。
func Apply(c Config) { std.apply(c) }

func (m *manager) apply(c Config) {
	c = c.normalized()
	m.mu.Lock()
	defer m.mu.Unlock()

	old := m.h
	if old == nil {
		old = &handler{}
	}
	errChanged := !m.inited || !c.sameError(m.cur)
	settingChanged := !m.inited || !c.sameAccess(m.cur)
	accChanged := settingChanged || (c.Access != "" && old.access == nil)
	if !errChanged && !accChanged {
		return
	}

	next := &handler{errLog: old.errLog, access: old.access}
	level, on := severity(c.Level)
	next.level = level
	if errChanged {
		next.errLog = nil
		if on {
			next.errLog = newErrorLogger(c.ErrorPath)
		}
	}
	if accChanged {
		next.access = m.newAccessLogger(c)
		if settingChanged && (c.Access == "" || next.access != nil) {
			logrus.Info(c.String())
		}
	}
	clog.RegisterHandler(next)
	m.h, m.cur, m.inited = next, c, true

	if errChanged && old.errLog != nil && old.errLog != next.errLog {
		closeHandler(old.errLog)
	}
	if accChanged && old.access != nil && old.access != next.access {
		closeHandler(old.access)
	}
}

func newErrorLogger(path string) clog.Handler {
	switch path {
	case "":
		return clog.NewLogger(clog.CreateStdoutLogWriter())
	case "none":
		return nil
	}
	w, err := clog.CreateFileLogWriter(path)
	if err != nil {
		logrus.WithField("err", err).Errorf("Xray 运行日志无法写入 %s，改为标准输出", path)
		return clog.NewLogger(clog.CreateStdoutLogWriter())
	}
	return clog.NewLogger(w)
}

func (m *manager) newAccessLogger(c Config) clog.Handler {
	if c.AccessConsole {
		m.lastErr = ""
		return clog.NewLogger(clog.CreateStdoutLogWriter())
	}
	if c.Access == "" {
		m.lastErr = ""
		return nil
	}
	if err := check(c.Access); err != nil {
		if msg := c.Access + ": " + err.Error(); msg != m.lastErr {
			logrus.WithField("err", err).Errorf("访问日志无法写入 %s，节点照常运行，之后每次拉取配置时重试", c.Access)
			m.lastErr = msg
		}
		return nil
	}
	if m.lastErr != "" {
		logrus.Infof("访问日志已恢复写入 %s", c.Access)
		m.lastErr = ""
	}
	w := newRotating(c)
	return clog.NewLogger(func() clog.Writer { return w })
}

func newRotating(c Config) *rotating {
	w := &rotating{lj: &lumberjack.Logger{
		Filename:   c.Access,
		MaxSize:    c.MaxMB,
		MaxBackups: c.Backups,
		LocalTime:  true,
		Compress:   true,
	}}
	w.std = stdlog.New(w.lj, "", stdlog.Ldate|stdlog.Ltime|stdlog.Lmicroseconds)
	return w
}

// check 拿到设置时先试着打开，及早发现路径是目录、上级是文件、只读、磁盘满这类问题。
func check(path string) error {
	if fi, err := os.Stat(path); err == nil && fi.IsDir() {
		return errors.New("这是一个目录")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	return f.Close()
}

// rotating Xray 的写入器：时间格式与 Xray 自带的文件日志相同，满了由 lumberjack 切分、压缩、删最老的。
// Xray 空闲一分钟会 Close 写入器、之后再取同一个，lumberjack 关闭后再写会自动重新打开。
type rotating struct {
	lj  *lumberjack.Logger
	std *stdlog.Logger
}

func (w *rotating) Write(s string) error {
	w.std.Print(s)
	return nil
}

func (w *rotating) Close() error { return w.lj.Close() }

func closeHandler(h clog.Handler) {
	if c, ok := h.(interface{ Close() error }); ok {
		if err := c.Close(); err != nil {
			logrus.WithField("err", err).Debug("关闭旧的日志处理器失败")
		}
	}
}

// String 给日志用的简短描述。
func (c Config) String() string {
	if c.AccessConsole {
		return "访问日志：标准输出"
	}
	if c.Access == "" {
		return "访问日志：不记录"
	}
	return fmt.Sprintf("访问日志：%s（单个文件 %dMB，旧文件 %d 份）", c.Access, c.MaxMB, c.Backups)
}
