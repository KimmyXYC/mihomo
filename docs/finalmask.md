# FinalMask 出站配置

默认构建直接调用 [Xray-core 8822721](https://github.com/XTLS/Xray-core/tree/882272144349/transport/internet/finalmask) 的配置解析和掩码实现。运行时无需安装 Xray-core 或 v2rayN。配置写在单个出站的 `finalmask` 下，层内字段沿用 [Xray 配置](https://github.com/XTLS/Xray-core/blob/882272144349/infra/conf/transport_finalmask.go) 的大小写。也接受旧字段 `max-split`、`rand-range` 和 `quic-params`。

## VLESS 双向握手

```yaml
proxies:
  - name: vless-mask
    type: vless
    server: example.org
    port: 443
    uuid: "替换为节点 UUID"
    network: tcp
    tls: false
    encryption: "mlkem768x25519plus.native.0rtt.替换为公钥"
    finalmask:
      tcp:
        - type: header-custom
          settings:
            clients:
              - - {type: str, packet: "SSH-2.0-PuTTY\r\n"}
            servers:
              - - {type: str, packet: "SSH-2.0-PuTTY\r\n"}
```

客户端发送第一组 `clients`，读取并校验第一组 `servers`，按此顺序完成所有轮次，再传递 VLESS Encryption 数据。固定前缀不匹配会使握手失败。YAML 中含转义符的前缀请用双引号。

内置订阅转换器可从 VLESS、VMess AEAD、Trojan、Hysteria、Hysteria2 和 TUIC 链接读取 `fm`。值为经过 URL 编码的 FinalMask JSON 对象。重复的 `fm` 或无效 JSON 会使该链接被跳过。外部订阅转换器也需要保留此字段。

## 层次和传输

写入从上到下经过各层，读取按相反顺序处理。最后一层最靠近套接字。独立的 `tls-fragment`、`tls-record-fragment` 和 `fragment` 仍然可用，先于 FinalMask 处理写入。

| 路径 | Xray 层类型 |
| --- | --- |
| TCP | `filter`、`header-custom`、`proxy-protocol`、`fragment`、`sudoku`、`xmc` |
| UDP | `filter`、`header-custom`、`mkcp-legacy`、`noise`、`salamander`、`sudoku`、`xdns`、`xicmp`、`realm`、`udphop` |

- 应用于 `direct` 和使用公共拨号器的代理出站。层的选择取决于到服务器的实际传输。VLESS 在 TCP 隧道中转发 UDP 时仍使用 TCP 层。此配置不会开启入站监听，Xray 的服务端专用行为（例如 `filter` 来源过滤）在客户端无效。
- UDP 的 `header-custom` 使用 `client` 和 `server`。自行创建套接字的 `udphop`、`xicmp`、`xdns` 需要放在 UDP 列表末尾。ICMP 可用性取决于操作系统和进程权限。只导入可信来源的配置，部分层支持脚本或额外网络连接。
- `fragment.settings.packets` 留空时按 Xray 的规则处理所有写入。若只处理首条 TLS 记录，请明确设置 `tlshello`。指定 `length` 或 `lengths`，以及可选的 `delay`、`delays`、`maxSplit`。

## QUIC

```yaml
finalmask:
  udp:
    - type: salamander
      settings: {password: "替换为服务端密码"}
  quicParams:
    congestion: bbr
    bbrProfile: standard
    maxIdleTimeout: 30
    keepAlivePeriod: 10
    disablePathMTUDiscovery: true
    disableGSO: true
```

在 VLESS XHTTP/3、Hysteria2 和 TUIC 中，`quicParams` 可设置流和连接接收窗口、超时（秒）、保活、并发入站流数量、路径 MTU 探测、GSO 及拥塞控制。支持 BBR、Reno 和指定 `brutalUp` 的 `force-brutal`。协商式 `brutal` 只适用于 Hysteria2。强制模式可使用 `brutalDisableLossCompensation`。

mihomo 保留自己的 QUIC 实现。Xray 的 Chrome Parrot 指纹模拟、服务端无状态重置设置和进程级调试环境变量不在此路径生效。协商式 Brutal 的丢包补偿由 sing-quic 控制。

## 构建和验证

默认构建要求 Go 1.27。旧工具链可使用 `go build -modfile=legacy.mod -tags legacy`，只提供 TCP `fragment` 和基础双向 `header-custom`，不支持扩展表达式、UDP 掩码或 QUIC 参数。旧构建使用独立的依赖锁定文件。

```sh
go test ./adapter ./adapter/outbound ./common/convert
XRAY_BIN=/path/to/xray go test ./adapter -run TestFinalMaskXrayVLESS -count=1
```

互操作测试使用临时 X25519 密钥、回环监听和本地回显服务，验证分享链接导入、双向前缀及连续两次加密连接。
