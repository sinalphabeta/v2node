package cmd

import (
	"fmt"
	"net"
	"net/http"
	_ "net/http/pprof"
	"strconv"

	log "github.com/sirupsen/logrus"
)

// pprofEnv 设了才开 pprof（两种模式都认），例如 127.0.0.1:6060。
const pprofEnv = "V2NODE_PPROF"

// pprofAddr 决定 pprof 监听的地址：环境变量优先，其次 config.json 的 PprofPort；都没有返回空。
func pprofAddr(env string, port int) (string, error) {
	if env == "" {
		if port == 0 {
			return "", nil
		}
		return net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), nil
	}
	host, p, err := net.SplitHostPort(env)
	if err != nil {
		return "", fmt.Errorf("%s=%q 格式不对，应为 127.0.0.1:6060 这样的地址", pprofEnv, env)
	}
	if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("%s=%q 端口不对", pprofEnv, env)
	}
	if !loopbackHost(host) {
		return "", fmt.Errorf("%s=%q 只能监听本机（127.0.0.1、::1 或 localhost）", pprofEnv, env)
	}
	return env, nil
}

func loopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// startPprof 在后台监听 pprof；地址不对或监听失败只记日志，不影响节点运行。
func startPprof(env string, port int) {
	addr, err := pprofAddr(env, port)
	if err != nil {
		log.WithField("err", err).Error("pprof 未开启")
		return
	}
	if addr == "" {
		return
	}
	go func() {
		log.Infof("pprof 监听 %s", addr)
		if err := http.ListenAndServe(addr, nil); err != nil {
			log.WithField("err", err).Error("pprof server failed")
		}
	}()
}
