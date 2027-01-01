# FinalMask 与 VLESS Mux.Cool 配置指南

本分支在 `upstream/Alpha` 基础上以原生方式（零 `xray-core` 依赖、保持 Go 1.20 兼容与单 `go.mod`）实现了以下出站增强能力：

1. **SNI 感知 TLS 分片与通用 TCP 分片**（`tls-fragment`、`tls-record-fragment`、`fragment`）
2. **原生 FinalMask**（TCP/UDP 掩码层、`quicParams` 调优、订阅链接 `fm=` 安全导入）
3. **原生 VLESS TCP Mux.Cool 多路复用**（`mux`）

## VLESS 加密 + FinalMask 双向握手示例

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

客户端按顺序发送 `clients[i]` 并校验 `servers[i]`，全部轮次完成后直接透传 VLESS Encryption / 应用数据（握手完成后连接标记为可直通，无额外锁开销）。固定前缀不匹配时握手直接失败。

内置订阅转换器支持从 VLESS、VMess AEAD、Trojan、Hysteria、Hysteria2 和 TUIC 分享链接解析 URL 编码的 `fm` JSON。重复 `fm`、非法 JSON 或包含不支持/不受信任的掩码层时会跳过该链接，不会静默降级为无掩码连接。

## 支持的掩码层

写入从上到下依次经过各层，读取按相反顺序处理，最后一层最靠近底层套接字。独立的 `tls-fragment`、`tls-record-fragment` 和 `fragment` 位于 `finalmask` 之前处理写入。

| 路径 | 原生支持的层类型 |
| --- | --- |
| TCP | `fragment`、`header-custom`（含 `capture`/`reuse`/`transform` 表达式）、`proxy-protocol`（v1/v2）、`sudoku` |
| UDP | `header-custom`、`salamander`、`mkcp-legacy`（`original`/`aes-128-gcm`/常见伪装头）、`noise`（静态/随机/`exp` 表达式，禁用 Lua 脚本）、`udphop` |

- `udphop` 自行创建套接字，必须放在 `finalmask.udp` 列表末尾；其后台跳端口协程绑定出站生命周期，节点关闭或重载时自动退出。
- 同时兼容短横线/下划线别名：`max-split`、`rand-range`、`quic-params`。

## QUIC 参数控制（`quicParams`）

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

在 VLESS XHTTP/3、Hysteria2 和 TUIC 中，`quicParams` 支持配置流/连接接收窗口、超时（秒）、保活、并发入站流数、关闭 PMTU 探测、单连接关闭 GSO 以及拥塞控制（`bbr`、`reno`、`brutal`、指定 `brutalUp` 的 `force-brutal` 和 `brutalDisableLossCompensation`）。

## VLESS TCP Mux.Cool

```yaml
proxies:
  - name: vless-mux
    type: vless
    server: example.org
    port: 443
    uuid: "替换为节点 UUID"
    network: tcp
    tls: false
    encryption: "mlkem768x25519plus.native.0rtt.替换为公钥"
    mux:
      enabled: true
      concurrency: 8      # 单条底层载体最大并发流数（默认 8，范围 1–65535）
      max-reuse-times: 0  # 单条底层载体最大累计复用次数（0 为不限）
```

- 仅复用 TCP 流，UDP/XUDP 保持独立。
- 每条底层物理载体连接仍完整经过 FinalMask、TLS 与 VLESS Encryption。
- 仅支持 `network: tcp`，不可与 `flow` 或 `smux` 同时启用。

## 测试验证

```sh
go test -race ./component/fragment/... ./component/finalmask/... ./transport/vless/... ./common/convert/... ./adapter/...
```
