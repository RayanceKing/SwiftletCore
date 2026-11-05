# SwiftletCore

使用 Swift 编写的纯血统网络代理内核。基于 Apple SwiftNIO 异步事件驱动框架，专为 iOS/visionOS `PacketTunnelProvider` 网络扩展设计，利用编译期 ARC 替代 GC 延迟，内存占用控制在 5MB–8MB。

---

## 架构总览

```
┌──────────────────────────────────────────────────────────────┐
│                     Inbound (入站)                            │
│  Socks5/        ← SOCKS5 协议服务器 (RFC 1928)                │
│  HTTP/          ← HTTP CONNECT 代理服务器 (RFC 7231)          │
│  NE/            ← VIF 双栈虚拟接口配置器 (IPv4+IPv6+DNS+MTU)   │
├──────────────────────────────────────────────────────────────┤
│                     Stack (协议栈)                            │
│  IPHeader/      ← IPv4/IPv6 零拷贝数据包解析器                 │
│  TCPHeader/     ← TCP 段解析器 + SYN-ACK 构建器               │
│  TCPChecksum    ← TCP 校验和计算 (IPv4/IPv6)                  │
│  TCPSession     ← 4元组会话跟踪 + NAT 表                      │
│  TUN2Socks      ← 虚拟 TCP 3次握手 + SOCKS5 桥接              │
│  TUN2Udp         ← UDP 会话 NAT 桥接 + 回复包组装               │
├──────────────────────────────────────────────────────────────┤
│                     Router (路由)                             │
│  TrieNode       ← 域名后缀 Trie 树 (Radix Tree)              │
│  RoutingRule    ← 多维规则 (域名/CIDR/UserAgent/ASN/逻辑)     │
│                   + RoutingPolicyBinding (规则→策略组绑定)    │
│  IPRadixTree    ← 位图 Radix Tree (O(32) IPv4 最长前缀)       │
│  AsyncDNS       ← UDP + DoH 异步 DNS 解析器 (TTL 缓存)       │
│  RoutingEngine  ← 中央路由决策引擎 (Actor + 上下文路由)       │
│  ProxyGroup     ← url-test / select 策略组 + 真实延迟探测     │
│  LatencyProbe   ← 经候选节点拨号 HEAD 测速 (非随机 RTT)      │
├──────────────────────────────────────────────────────────────┤
│                    Outbound (出站)                            │
│  PipelineFactory ← 统一出站门面 (选节点 + 拨号 + Fake-IP)     │
│  Shadowsocks/   ← AEAD 加密 (AES-GCM / ChaCha20-Poly1305)    │
│  ShadowsocksR/  ← SSR 协议 + 混淆插件 (auth_aes128 / tls1.2) │
│  Trojan/        ← Trojan-TLS 出站协议                         │
│  TLS/           ← REALITY TLS ClientHello 修改器 + ShadowTLS  │
│  VLESS/         ← VLESS-REALITY + WebSocket 出站引擎          │
│  WireGuard/     ← Noise_IKpsk2 握手 + Type 4 Transport AEAD   │
│  VMess/         ← VMess v1 协议 (MD5 + AES-128-CFB)          │
│  Hysteria2/     ← QUIC 帧 + Salamander 混淆引擎               │
│  TUIC/           ← TUIC v5 二进制帧 + 流多路分解器              │
│  Snell/          ← Snell v4 PSK 协议 + AES‑128‑GCM 会话加密     │
│  gRPC/           ← gRPC 5 字节帧编解码 + HTTP/2 流合成          │
│  AnyTLS/        ← 对称字节混淆引擎 (XOR + xorshift32)         │
│  Obfs/           ← Simple-Obfs HTTP/TLS 流伪装引擎             │
│  HTTP/          ← HTTP CONNECT 出站隧道                       │
│  UDP/           ← UDP 会话关联管理器 + 真实 DatagramBootstrap   │
│  ConnectionPool/← OutboundConnectionPool (actor, 按节点指纹)   │
├──────────────────────────────────────────────────────────────┤
│                    Transport (传输层)                         │
│  QUIC/          ← Network.framework NWProtocolQUIC 真实传输    │
│  QUIC/StreamBridge ← QUIC 字节流 → SwiftNIO Channel 适配       │
│  WireGuard/UDP  ← 真实 UDP socket + Type1/2/4 + keepalive      │
├──────────────────────────────────────────────────────────────┤
│                    Diagnostics (诊断)                         │
│  SessionInstrumentation ← 主流量路径会话埋点 (tracker/pool/PCAP)│
│  SessionDiagnosticsTracker ← actor 会话快照环形缓冲             │
│  PCAPPacketDumper        ← libpcap RAW (101) 抓包导出           │
└──────────────────────────────────────────────────────────────┘
```

---

## 支持的协议

### 入站协议 (Inbound)

| 协议 | 模块 | 说明 |
|------|------|------|
| **SOCKS5** | `Inbound/Socks5/` | RFC 1928：`NO AUTH` (0x00) 认证，`CONNECT` / `BIND` / `UDP ASSOCIATE` 三个命令，IPv4 / IPv6 / 域名地址类型；BIND 两阶段 reply + 反向 TCP relay，UDP ASSOCIATE 真实 `DatagramChannel` 封装/解封装并与 control TCP 生命周期绑定；异步双向流转发 |
| **HTTP CONNECT** | `Inbound/HTTP/` | HTTP 代理服务器，解析 `CONNECT host:port` 请求，返回 `HTTP/1.1 200`，转入零拷贝原始流转发 |
| **VIF Configurator** | `Inbound/NE/` | Apple NetworkExtension 双栈虚拟接口 | IPv4 `198.18.0.1/16` + IPv6 `fd00:a:b:c::1/64`，全局默认路由（`0.0.0.0/0` + `::/0`），DNS 劫持，MTU 1420 |

### Layer 3/4 协议 (Stack)

| 协议 | 模块 | 说明 |
|------|------|------|
| **IPv4** | `Stack/IPHeader.swift` | RFC 791 头部解析，零拷贝 `ByteBuffer` 切片，IHL / Total Length / Protocol / 分片标志 |
| **IPv6** | `Stack/IPHeader.swift` | RFC 8200 头部解析，Payload Length / Next Header / Hop Limit / Flow Label |
| **TCP** | `Stack/TCPHeader.swift` | RFC 793 段解析器，SYN / SYN-ACK / RST / FIN-ACK 构建器，Data Offset + Flags + 校验和 |
| **TCP Checksum** | `Stack/TCPChecksum.swift` | IPv4 伪头部 + IPv6 伪头部 16 位 Internet 补码校验和 |
| **TUN2Socks** | `Stack/TUN2SocksBridge.swift` | 用户空间 TCP 虚拟握手 (SYN → SYN-ACK)，4元组 NAT 会话表，IP 包 → SOCKS5 桥接 |
| **TUN2Udp** | `Stack/TUN2UdpBridge.swift` | UDP 数据包解析（8 字节头），4 元组 NAT 会话注册表，IPv4 伪头部 UDP 校验和，反向回复包组装 |

### 路由引擎 (Router)

| 组件 | 模块 | 说明 |
|------|------|------|
| **Domain Trie** | `Router/TrieNode.swift` | 域名后缀 Trie 树，最长匹配优先，O(labels) 查找，10k 规则 < 10µs/次 |
| **CIDR Matcher** | `Router/RoutingRule.swift` | IPv4 最长前缀匹配，O(32) 查找，支持 `/0` 到 `/32` |
| **IP Radix Tree** | `Router/IPRadixTree.swift` | IPv4/IPv6 位图压缩前缀树，O(32/128) 单次查找，10k 规则插入+查找 < 100ms |
| **Keyword Matcher** | `Router/TrieNode.swift` | 域名关键词线性扫描 |
| **Async DNS** | `Router/AsyncDNSResolver.swift` | UDP (端口 53) + DoH (DNS over HTTPS) 双传输，TTL 缓存，A / AAAA 并发查询 |
| **Routing Engine** | `Router/RoutingEngine.swift` | Actor 中央决策引擎，优先级：域名后缀 → 关键词 → UserAgent/ASN/逻辑 → CIDR → 默认 |

### 出站协议 (Outbound)

| 协议 | 模块 | 加密 / 认证方式 | 说明 |
|------|------|-----------------|------|
| **AnyTLS** | `Outbound/AnyTLS/` | XOR + xorshift32 PRNG | 对称混淆，种子 → 密钥流，原地 XOR 突变，双重 XOR = 还原 |
| **REALITY** | `Outbound/TLS/` | 原始 TLS 1.3 字节修改 | ClientHello 解析/序列化，Auth Key + Padding 扩展注入，SNI 替换，长度重算 |
| **Shadowsocks** | `Outbound/Shadowsocks/` | `aes-128-gcm` / `aes-256-gcm` / `chacha20-poly1305` | CryptoKit 硬件 AEAD，HKDF-SHA1 密钥派生，0x3FFF 分块，Salt + Nonce + Tag |
| **ShadowsocksR** | `Outbound/ShadowsocksR/` | AES‑CFB / RC4‑MD5 / ChaCha20 流密码 + 协议插件 + 混淆插件 | SSR 协议插件层 (`origin`, `auth_aes128_sha1`, `auth_chain_a`) + 混淆插件层 (`plain`, `http_simple`, `tls1.2_ticket_auth`) + `SSRStreamCipherHandler` 连续 keystream 加密层（IV 明文前置、`EVP_BytesToKey`、AES‑CFB via CommonCrypto、纯 Swift ChaCha20），已接入 live TCP connector |
| **ShadowTLS v3** | `Outbound/ShadowTLS/` | TLS 1.3 握手劫持 + HMAC-SHA256 挑战注入 | 三阶段状态机 + v3 挑战令牌：HMAC(password, ClientHello.random).prefix(8) 注入 Session ID，ServerHello 响应验证 |
| **Snell v4** | `Outbound/Snell/` | PSK + HKDF-SHA256 + AES-128-GCM | 16 字节 Nonce → 会话密钥派生，加密元数据帧 (addrType + address + port + command)，握手验证 + 流式 AEAD 加解密 |
| **Trojan** | `Outbound/Trojan/` | TLS 1.3 + SHA-224 | SHA-224 密码哈希 (56 字节 hex)，SOCKS5 地址编码，TLS 加密通道 |
| **UDP Association** | `Outbound/UDP/` | Actor 并发会话管理 | 4元组 UDP 会话跟踪，30s 空闲超时自动清理；`DatagramUDPTransport` 明文 UDP relay；WireGuard 改由 `WireGuardUDPTransport` 走真实 UDP socket，Hysteria2 / TUIC 改由 QUIC transport |
| **VLESS-REALITY** | `Outbound/VLESS/` | VLESS v0 + REALITY | UUID 认证 (16 字节)，REALITY 握手，三阶段状态机 (handshake → request → streaming) |
| **VLESS-WebSocket** | `Outbound/VLESS/` | RFC 6455 Binary Frame | WebSocket 帧编解码，Client→Server XOR 掩码，7/16/64 bit 扩展长度，零拷贝透传 |
| **VMess v1** | `Outbound/VMess/` | MD5 + AES-128-CFB | UUID + 时间戳动态密钥，加密指令块 (端口/地址/填充)，反重放 |
| **WireGuard** | `Outbound/WireGuard/` | Curve25519 ECDH + HKDF-SHA256 + ChaCha20-Poly1305 | Noise_IKpsk2_25519 握手 (Type 1/2)，Type 4 Transport Data 加密/解密；`WireGuardUDPTransport` 提供真实 UDP socket、Type2 响应消费、handler 安装、inner IP packet 回调与 keepalive，挂在 `SwiftletTunnelProvider.wireGuardNode` 的 L3 raw packet 主路径。**当前是简化 Noise 变体，不保证与标准 WireGuard 服务端互通** |
| **Hysteria 2** | `Outbound/Hysteria2/` | QUIC Varints + 自定义帧 + Salamander XOR 混淆 | Type 0x401 TCP/0x402 UDP 请求帧，0x403 数据帧；`Hysteria2QUICStreamHandler` 把 handshake 前缀 + `tcpData` 帧挂到真实 QUIC 字节流，支持拆包 / 粘包重组 |
| **TUIC v5** | `Outbound/TUIC/` | 原始 QUIC 流二进制帧 + Actor 多路复用 | 5 种帧类型编解码，边界安全 nil‑on‑partial 流解码器，Actor 并发流管理器；`TUICQUICStreamHandler` 将 `authenticate` + `connect` + `packet` 帧挂到真实 QUIC 字节流 |
| **gRPC Transport** | `Outbound/gRPC/` | HTTP/2 流多路复用 + 5 字节 gRPC 帧 | gRPCFrameCodec (0x00 + 4B BE 长度)，HTTP/2 流合成 (:method=POST, :path=/{svc}/Tun)，支持 VMess/VLESS/Trojan+gRPC 组合 |
| **Simple-Obfs** | `Outbound/Obfs/` | HTTP/TLS 流伪装 | HTTP 模式前置 GET 请求头 + 剥离 HTTP 响应头，TLS 模式前置 ClientHello + 剥离握手记录至 Application Data |
| **Streaming HTTP Obfs** | `Outbound/Obfs/` | HTTP POST 流式分块编码/解码 | 每块代理数据独立包装为 HTTP POST（动态 Content-Length），入站 HTTP 响应流式解帧（Header 扫描 → 精确 Body 切片），支持 VMess+HTTP / VLESS+HTTP / Trojan+HTTP 组合 |
| **HTTP CONNECT** | `Outbound/HTTP/` | HTTP/1.1 CONNECT 隧道 | `CONNECT host:port` 请求 + 200 响应解析，可选 TLS 嵌套 (`isTLSEnabled`) |

> 上表描述的是协议能力覆盖；Hysteria2 / TUIC / WireGuard / SSR / DoQ 现已
> 分别接入 QUIC、UDP 与流密码传输层。哪些链路已有真实互通验证、哪些仍只是
> 组件级验证，见下方「当前能力边界」。

---

## 依赖

| 库 | 用途 |
|----|------|
| [swift-nio](https://github.com/apple/swift-nio) | 异步事件驱动网络框架 (NIOCore + NIOPosix) |
| [swift-nio-ssl](https://github.com/apple/swift-nio-ssl) | TLS 支持 (Trojan / HTTPS 协议) |
| `CryptoKit` (系统) | AEAD (Shadowsocks / WireGuard)，Curve25519 ECDH + HKDF-SHA256 (WireGuard Noise)，MD5 (VMess)，SHA-1 HMAC (HKDF) |
| `CommonCrypto` (系统) | SHA-224 (Trojan)，AES-128-CFB (VMess) |
| `Network.framework` (系统) | UDP / DoH DNS 传输 (AsyncDNSResolver)；`NWProtocolQUIC` 提供真实 QUIC 握手、TLS、ALPN 与 DATAGRAM（Hysteria2 / TUIC / DoQ） |
| `Security.framework` (系统) | `SecRandomCopyBytes` 安全随机数；QUIC TLS 验证 / SNI 设置 |

---

## 编译 & 测试

```bash
# 在受限 / 容器化环境（SwiftPM manifest 沙箱无法嵌套）中使用：
swift build --disable-sandbox
swift test --disable-sandbox

# 常规环境可直接使用：
swift build
swift test

# 建议的回归顺序（定向验证主链路）
swift test --disable-sandbox --filter RoutingPolicySelectionTests
swift test --disable-sandbox --filter ShadowsocksLiveLinkIntegrationTests
swift test --disable-sandbox --filter QUICTransportIntegrationTests
swift test --disable-sandbox --filter WireGuardUDPTransportIntegrationTests
swift test --disable-sandbox --filter SSRStreamCipherIntegrationTests
swift test --disable-sandbox --filter Socks5ExtendedCommandsIntegrationTests
swift test --disable-sandbox --filter DoQClientTests
swift test --disable-sandbox --filter SessionInstrumentationIntegrationTests
swift test --disable-sandbox --filter SwiftletEngineLifecycleTests
swift test --disable-sandbox
```

### 本地代理链路

`Socks5Server`、`HTTPInboundHandler`（HTTP CONNECT）与 `SwiftletTunnelProvider`
（NE TUN TCP）现在共用同一个 `OutboundPipelineFactory` 出站门面：先做 Fake-IP
反查与路由决策，再按 `[Rule]` 目标绑定的策略组 / 裸节点名解析 leaf 节点，最后
通过 `ProxyConnectionFactory` 拨号，握手完成后切换为双向原始字节 relay。

- `[Proxy]` 保留声明名（`namedNodes`），`[Proxy Group]` 物化为 `ProxyGroup` actor；
- `[Rule]` 的第三列策略组名保留在 `RoutingPolicyBinding` 中，按最长域名后缀 →
  关键词 → `FINAL` 顺序匹配；`DIRECT` / `REJECT` / `BLOCK` 仍走原有决策；
- `url-test` 组通过 `ProxyNodeLatencyProbe` 经候选节点真实拨号 + HTTP HEAD
  测速（失败记 `Int.max`），不再使用随机 RTT；
- UDP 出站由 `DatagramUDPTransport` 使用真实 `DatagramBootstrap` 发送明文 UDP
  并回写 reply；NE 路径的 `handleUDPForward` 已接入；
- 未配置节点时回退直连；无法解析的策略组回退 `nodes.first`。

`ShadowsocksLiveLinkIntegrationTests` 已用真实 socket 起
`origin echo server` + 测试专用真实 Shadowsocks AEAD server，验证
SOCKS5 / HTTP CONNECT → SS 加密链路 → origin 的双向 payload 与 close
propagation，以及 BLOCK 决策不会打开上游 socket。该测试也暴露并修复了
`ShadowsocksOutboundHandler` 中 `channelActive` 覆盖首个 write 已建立的
session/salt 的竞态。

`ProxyTCPIntegrationTests` 的两个「请求与 payload 合并写入」用例原先按
**单次 TCP read** 等待，当 200 / SOCKS5 reply 与 echo payload 被合并进同一个
segment 时，第二个 waiter 会挂到 5s 超时。现统一改为按**累计字节数**等待
（`ReadCollector.waitForTotal`），与其余 live-link 套件一致；修复后连续
5 次全量回归均通过。

### 传输层与主流量路径

- **QUIC**：不引入第三方 QUIC 依赖，改用 Apple `Network.framework` 的
  `NWProtocolQUIC`（ALPN `hysteria2` / `tuic` / `doq`、TLS SNI、DATAGRAM）。
  `QUICStreamBridge` 通过 `127.0.0.1:0` loopback TCP listener 把 QUIC 字节流
  适配回主流量路径要求的 `EventLoopFuture<Channel>`，因此 SOCKS5 / HTTP
  CONNECT / TUN 的 relay、背压与 close propagation 契约不变。
- **WireGuard**：L3 raw IP packet tunnel，不以 per-session TCP connector 拨号；
  在 `SwiftletTunnelProvider.wireGuardNode` 配置后，`packetFlow.readPackets`
  的整包在握手 ready 时直接送进 `WireGuardUDPTransport`，回包写回
  `writePackets`。握手失败自动回退 TUN2Socks / TUN2Udp。
- **SSR**：`SSRObfsPluginHandler → SSRProtocolPluginHandler →
  SSRStreamCipherHandler → TCP socket`，补齐此前缺失的 legacy 流密码层。
- **SOCKS5**：`BIND` 采用「accepted child `channelActive` 才 resolve accept
  gate + 延迟关闭 parent listener」的模式，避免半接受 child 被一起 tear down；
  `UDP ASSOCIATE` 使用真实 `DatagramChannel`，控制连接关闭即回收 relay。
- **DoQ**：`SecureDNSRacingClient` 的 `.doq` 分支走真实 `DoQClient`
  （RFC 9250：ALPN `doq`、2 字节大端 DNS 长度前缀、双向 QUIC stream），
  不再退化为 DoH。
- **诊断三件套**：`OutboundPipelineFactory.connect(on:target:session:)` 是
  唯一汇合点。入站 edge 用真实客户端 socket 地址与稳定 UUID 构造
  `SessionContext`，注册到 `SessionDiagnosticsTracker`，记录路由结果，
  在 upstream pipeline 尾部安装 `SessionTelemetryHandler` 统计真实双向字节数，
  关闭时 flush 并 close 快照。`OutboundConnectionPool` 在每次拨号时查询，
  `connectPooled` 的复用标记绑定真实 session ID（不再是占位 `UUID()`）。
  `PacketCaptureTap` 从 `packetFlow` 的 IPv4/IPv6 原始 L3 包、本地生成的
  TCP/UDP 回复包以及 WireGuard egress 包取数，导出 libpcap LINKTYPE_RAW (101)。
  PCAP 默认关闭；连接回收默认 `.disabled`（现有 TCP 协议的 cipher/address
  状态绑定单会话），仅在注入 `ReusableOutboundSession` 并显式设为 `.optIn`
  时才重放会话管线并回收活通道。

### 当前能力边界

下表区分「已有协议编解码 / handler」与「真正可拨号的 live 传输链路」，
避免把单元测试覆盖误读为外部互通能力。

| 能力 | 状态 |
|------|------|
| Shadowsocks（含 simple-obfs http/tls） | ✅ 真实 TCP 拨号 + AEAD，已有真实服务端互通测试 |
| Trojan / VMess / VLESS（TCP 传输） | ✅ 接入统一 live TCP connector |
| 明文 UDP relay（TUN UDP） | ✅ `DatagramUDPTransport`，真实 `DatagramBootstrap` |
| 路由策略组 / 规则绑定 / 真实测速 | ✅ 已接入 engine 与 NE 路径 |
| Hysteria2 / TUIC | ✅ 系统 `NWProtocolQUIC` 真实传输 + `QUICStreamBridge` + 帧 handler，已接入 `ProxyConnectionFactory`；`QUICTransportIntegrationTests` 用可注入的 in-process transport 验证拨号与帧。⚠️ 尚未与真实公网 Hysteria2 / TUIC 服务端做互通验证；Salamander 混淆属于 QUIC datagram 层，不在 frame stream 层 |
| WireGuard | ✅ 真实 UDP socket + Type1/2/4 + keepalive，已挂在 NE 的 L3 raw packet 主路径；⚠️ `WireGuardNoiseMachine` 是简化 Noise 变体（Curve25519 + HKDF-SHA256 + `send`/`recv` 派生），不是标准 WireGuard 的 BLAKE2s / MAC1 / MAC2 / TAI64N 完整实现，不保证与标准服务端互通 |
| ShadowsocksR | ✅ legacy 流密码层（AES-CFB / RC4-MD5 / ChaCha20 / none）已接入 live TCP connector，含 NIST / RFC 向量与真实 socket 互通测试 |
| SOCKS5 `BIND` / `UDP ASSOCIATE` | ✅ 已实现，含真实 socket 集成测试（BIND 两阶段 reply、UDP 封装、close propagation） |
| DoQ (DNS over QUIC) | ✅ `DoQClient` 实现 RFC 9250 并接入 `SecureDNSRacingClient` 的 `.doq` 分支，不再退化为 DoH |
| 连接池 / `SessionDiagnosticsTracker` / PCAP dumper | ✅ 已接入主流量路径：真实 `SessionContext`（客户端 socket + 稳定 UUID）、路由结果、双向字节计数、关闭快照；`connectPooled` 与 `.optIn` 复用均绑定真实 session ID；`PacketCaptureTap` 从 TUN 原始 L3 包取数并导出 libpcap。⚠️ PCAP 默认关闭，通道回收默认 `.disabled`（现有 TCP 协议单会话绑定 cipher/address 状态），需注入可重放 session pipeline 才启用 |
| 出站组合枚举 (`OutboundDialer`) | ⚠️ 组合能力与 `connectPooled` 存在；主流量路径使用 `OutboundPipelineFactory`，该枚举不是默认拨号入口 |
| TUN2Socks IPv6 TCP 会话 | ⚠️ `TCPSessionKey` 目前只存 IPv4 四元组；`TUN2SocksBridge.extractAddresses` 对 `.ipv6` 包返回 `0.0.0.0` 占位，IPv6 TCP 会话会塌缩到同一 key。IPv6 头部解析 / 校验和 / VIF 双栈配置可用，但 IPv6 TCP 会话隔离与回复组装尚未实现 |
| REALITY ClientHello Key Share | ⚠️ `RealityTLSModifier.makeBaseClientHello` 的 x25519 Key Share 为 32 字节 `0xCC` 占位，不是真实公钥；当前验证的是 ClientHello 结构修改与扩展注入，未完成真实 TLS 1.3 握手 |
| 公网服务端互通 | ⚠️ QUIC / WireGuard / SSR / DoQ 的验证均为可注入 transport 或测试专用 peer；尚未与真实公网服务端做端到端互通验证 |

### 平台要求

| 平台 | 最低版本 |
|------|----------|
| iOS | 15.0 |
| macOS | 12.0 |
| tvOS | 15.0 |
| visionOS | 1.0 |

### 测试覆盖

```
839 tests | 175 suites

入站:
  SOCKS5:               1 test
  HTTP Inbound:        13 tests
  VIF Configurator:    36 tests

协议栈:
  IP Parser:           12 tests
  TUN2Socks:            4 tests
  TUN2Udp:             28 tests (UDP 解析 + 校验和 + NAT + 回复组装)

路由:
  Router:              42 tests (Trie/CIDR/RadixTree/UserAgent/ASN/逻辑规则 + 10k 性能基准)

出站:
  Shadowsocks:         10 tests
  ShadowsocksR:        15 tests (URI 解析 + 协议/混淆插件 + 状态机)
  Trojan:              10 tests
  REALITY / ShadowTLS: 51 tests (TLS 修改 8 + ShadowTLS v3 43)
  VLESS-REALITY:       13 tests
  VLESS-WebSocket:      8 tests
  VMess v1:            16 tests
  WireGuard:           61 tests (Noise 21 + Transport Data 40)
  Hysteria 2:          38 tests (帧/QUIC/Salamander/UDP)
  TUIC v5:            130 tests (帧编解码 84 + 多路复用 46)
  Snell v4:            30 tests (密钥派生 + AEAD + 握手 + 元数据帧)
  gRPC Transport:      24 tests (帧编解码 + 分段 + 配置 + 订阅解析)
  Simple-Obfs:         27 tests
  Streaming HTTP Obfs: 32 tests (POST 包装 + 响应解帧 + OutboundProtocol 工厂)
  AnyTLS:               8 tests
  HTTP Outbound:        9 tests
  UDP Association:      9 tests

集成:
  Proxy TCP Integration: 2 tests (SOCKS5 / HTTP CONNECT real TCP relay)
  Shadowsocks Live Link: 3 tests (真实 SS AEAD 服务端 + origin echo + close 传播)
  Routing Policy Selection: 19 tests (named nodes / 规则绑定 / 真实测速 / 节点选择)
  QUIC Transport Integration: 5 tests (NetworkQUICTransport / StreamBridge / Hysteria2 / TUIC)
  WireGuard UDP live session: 3 tests (endpoint 解析 + 真实 UDP Type4 往返)
  SSR stream cipher and live link: 8 tests (MD5/AES-CFB/ChaCha20 向量 + 3 种 cipher 真实 socket)
  SOCKS5 extended commands: 10 tests (UDP codec 8 + BIND / UDP ASSOCIATE 真实 socket 2)
  DoQClient RFC 9250:   新增 DoQ 相关测试（与既有 Secure DNS 合计 11 tests / 3 suites）
  Session instrumentation: 8 tests (真实 SOCKS5 快照 / BLOCK 快照 / 标签 / 池复用 / PCAP)
  Ecosystem Pipeline:   1 test
  Outbound Connection Pool: 26 tests
  Subscription Parser:  70 tests
  Secure DNS:           36 tests (竞速 + 配置 + 数据包)
  Legacy:               3 tests
  Omni Protocol:        5 tests (HTTP + UDP 联动)
```

> 上述分项计数为按模块的历史统计，总数以 `swift test` 实际输出为准。

