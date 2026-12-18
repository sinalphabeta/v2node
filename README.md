# v2node
A v2board backend base on moddified xray-core.
一个基于修改版xray内核的V2board节点服务端。

**注意： 本项目需要搭配[修改版V2board](https://github.com/wyx2685/v2board)**

## 软件安装

### 一键安装

```
wget -N https://raw.githubusercontent.com/sinalphabeta/v2node/main/script/install.sh && bash install.sh
```

### 节点机模式（配合 V2go / Gvboard 面板一次性接入）

在面板系统配置「节点」中开启「节点机一次性接入」后，可在「节点机」页面添加服务器并生成一次性安装命令：

```
wget -N https://raw.githubusercontent.com/sinalphabeta/v2node/main/script/install.sh && bash install.sh --panel https://面板地址 --code 接入码
```

已安装 v2node 的服务器也可以直接执行：

```
v2node enroll --panel https://面板地址 --code 接入码 && systemctl restart v2node
```

- 接入后本机专属凭据保存在 `/etc/v2node/machine.json`（仅 root 可读），`v2node server` 会自动以节点机模式运行，由面板下发节点与日志级别，并支持面板远程更新。
- 删除 `/etc/v2node/machine.json` 并重启即可切回传统 `config.json` 模式。
- 本机地址：启动后和之后每 30 分钟，分别只用 IPv4、只用 IPv6 请求面板（`/api/v2/server/machine/ip`，不访问第三方、不走代理环境变量），取得出口 IPv4、IPv6，再读网卡上的公网地址（IPv4、IPv6 各最多 8 个，不含 IPv6 临时地址），随拉取配置带给面板显示。某个栈没取到时沿用上次的值。
- 排查内存 / 协程（pprof）：设环境变量 `V2NODE_PPROF`（如 `127.0.0.1:6060`）后启动，只能监听本机（`127.0.0.1`、`::1`、`localhost`），别的地址不开并在日志里说明原因；不设不开。systemd 下写在 `/etc/systemd/system/v2node.service.d/pprof.conf`（`[Service]` 下一行 `Environment=V2NODE_PPROF=127.0.0.1:6060`），`systemctl daemon-reload && systemctl restart v2node`；面板远程更新后照样生效。之后 `curl -s 127.0.0.1:6060/debug/pprof/heap > heap.pb.gz` 取内存快照，`go tool pprof` 查看。传统 `config.json` 模式也认这个变量（优先于 `PprofPort`）。

### 访问日志

- 节点机模式：在面板编辑节点机，打开「访问日志」并填保存路径（如 `/var/log/v2node/access.log`，目录不存在会自动建），每个连接写一行。单个文件写满设定大小后切一片并 gzip 压缩，旧文件最多保留设定份数，多出的删最老的。改设置在下次拉取配置时生效，不重启节点。
- 传统 `config.json` 模式：`Log.Access` 填路径（`none` 不记，留空写到标准输出），`Log.AccessMaxSize` 单个文件大小（MB，默认 50），`Log.AccessBackups` 旧文件份数（默认 3）。
- 路径打不开（是目录、磁盘满、只读等）时节点照常运行、不记访问日志，错误写进运行日志（`journalctl -u v2node`），之后每次拉取配置自动重试。
- 运行日志（日志级别控制的那部分）照旧输出到标准输出，由 systemd 收进系统日志。

### Docker-Compose 安装

```
wget -N https://raw.githubusercontent.com/sinalphabeta/v2node/master/script/docker-compose-install.sh && bash docker-compose-install.sh
```

## 审计

搭配支持的面板（V2go）时，直接在面板编辑节点并绑定审计规则即可，无需在节点本地 `config.json` 添加额外配置：

- 节点未绑定任何审计规则时，面板下发 `audit_enable: false`，节点不请求审计接口也不产生额外开销。
- 节点绑定审计规则后，面板下发 `audit_enable: true` 并实时生效（热启停，不断开现有连接）；节点通过 `/api/v1/server/UniProxy/audit` 拉取该节点绑定的启用规则，并随流量定期上报命中记录。
- 规则动作：记录（放行并上报）、阻断（断开连接并上报）、隔离用户（断开连接并上报面板隔离账号）、封禁用户（断开连接，本节点 10 分钟内拒绝该用户的所有连接，面板收到上报后封禁整个账号）。
- 节点不做 DNS 解析：域名规则只匹配客户端请求或嗅探到的域名，IP 规则只匹配直接以 IP 访问的连接。
- 面板不支持审计接口（返回 404）时视为没有规则。

## 构建
``` bash
GOEXPERIMENT=jsonv2 go build -v -o build_assets/v2node -trimpath -ldflags "-X 'github.com/sinalphabeta/v2node/cmd.version=$version' -s -w -buildid="
```

## Stars 增长记录

[![Stargazers over time](https://starchart.cc/sinalphabeta/v2node.svg?variant=adaptive)](https://starchart.cc/sinalphabeta/v2node)
