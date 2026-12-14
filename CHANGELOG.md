# 2026.12.14

## 收尾判定不再区分重置与正常结束的先后

下一节要求「另一个方向先正常结束」才把连接重置视为正常收尾，实测 SSH 退出时不成立。客户端收到服务器的最后一条消息后立即退出并发出 RST，重置先到达代理；服务器要等收到经代理转发的关闭消息后才关闭，代理从服务器一侧读到 EOF 更晚。按原规则，退出 SSH 仍会打印 `transport data error`。

- `reportable` 放宽：一侧是连接重置、另一侧最终正常结束，即视为正常收尾，不再区分先后。
- 仍然报告：两侧都没有正常结束（例如两侧都被重置），或出现连接重置以外的错误。

**日志行为变更**：与下一节合并后的效果是，只要有一侧正常结束，另一侧的连接重置就不再输出 `transport data error`。代价是客户端在会话中途异常断开、随后服务器正常关闭的情况，也不再作为错误报告，只保留 `closed after` 一行。

**验证**：经 Gocks 转发登录本机 sshd，共 3 个命令会话和 3 个交互式 `exit` 会话，客户端退出时以 RST 关闭连接。修改前 6 个会话均输出 `transport data error`，修改后为 0。`go vet ./...`、`go test ./... -race` 通过，六平台 `make` 编译通过。测试在 Linux 上进行，客户端的 RST 通过 `SO_LINGER=0` 模拟，未在 Windows 上原生验证。

## 隧道收尾阶段的连接重置不再记为错误

修复 SSH 等客户端主动退出后，日志出现 `transport data error ... wsarecv: An existing connection was forcibly closed by the remote host` 的误导。客户端在收到服务器最后的数据后立即退出，其 TCP 协议栈以 RST 而非 FIN 关闭连接，这条连接上的读取因此得到「连接被重置」而不是 EOF。这是正常的收尾过程，此前被当作传输错误打印。

- `tunnel.TransportDataContextStats` 改为在两个方向都结束后统一判定：新增 `reportable`，按完成顺序返回第一个值得报告的错误。若某个方向的错误是连接重置，且另一个方向在此之前已正常结束（EOF 等既有 `isBenign` 情形），则视为正常收尾，不返回错误。
- 新增 `isConnReset`：Unix 下匹配 `ECONNRESET` / `ECONNABORTED` / `EPIPE`，Windows 下匹配 `WSAECONNRESET` / `WSAECONNABORTED`（`reset_unix.go` / `reset_windows.go`）。
- 先于对端正常结束出现的重置（会话中途对端断开）、两侧都被重置以及其它错误，仍照旧返回。

**日志行为变更**：一个方向正常结束、另一个方向随后被重置的隧道，不再输出 `transport data error` 行；`[TCP] ... closed after ...` 行不变。SOCKS5 / HTTP 代理走同一函数，判定结果相同。

**验证**：新增用例在修改前可复现该错误（`read: connection reset by peer`），修改后通过。`internal/tunnel` 覆盖真实 RST 的读、写错误识别，两种完成顺序，以及「中途断开仍报告」。`go build ./...`、`go vet ./...` 通过，`gofmt -l cmd internal` 无输出，`go test ./... -race` 全部包通过；darwin/linux/windows × amd64/arm64 六平台交叉编译与 `go vet` 通过（在 Linux 上以 Go 1.26.12 运行）。未在 Windows 上原生运行，`WSAECONNRESET` 的匹配仅经交叉编译确认。

# 2026.11.30

## 内部清理（重构批次 A）

- `constant.UDPIdleTimeout` 由 `var` 改为 `const`。它是常量包内唯一的可变全局项，仅被 UDP 中继的三个协程只读使用，改为常量后消除可被并发改写的假配置项。
- 删除无调用的 `server.Serve`，统一使用 `server.ServeListener`（`cmd` 与各代理/转发入口本就如此）。
- `tunnel.copyHalf` 的 32 KiB 拷贝缓冲提为函数内常量 `copyBufferSize`，与 UDP 缓冲已集中定义的做法一致。
- `protocol/socks5` 内部专用方法降级为不导出：`Addr.ParseFrom`/`Decode`/`Encode`/`Length`、`UDPHeader.Marshal`/`Unmarshal`；`UDPDatagram.Marshal`/`Unmarshal` 仍导出，因其被 `proxy/socks5` 的 UDP 中继使用。

**内部 API 变更**：删除 `server.Serve`；上述 `Addr` 与 `UDPHeader` 方法由导出改为不导出。无 CLI、日志文本与运行时行为变化。

**验证**：`go build ./...`、`go vet ./...` 通过，`gofmt -l cmd internal` 无输出，`go test ./... -race` 全部包通过；darwin/linux/windows × amd64/arm64 六平台交叉编译通过。本批仅涉及内部可见性、死代码与常量，无运行时行为变化，未额外做端到端联调。

# 2026.11.18

## 启动日志改为链路图

- 每条规则只打印一行数据流：`listen <scheme>://<addr> -> [n] <scheme>://<addr> -> target ...`。箭头方向即数据方向，原本单独一行的 `forward chain` 被合并，`[0]` 起始序号换成从 1 开始的 `[n]`，与 `-F` 顺序一致。
- 代理规则（`http`/`socks5`/`mix`）链尾显示 `target (from request)`；端口转发（`tcp`/`udp`）显示固定目标，如 `target internal:443`。
- 配了凭据的监听端或上游跳标注 `(auth)`，仍不打印用户名与密码。
- 新增 `routeString` / `endpointString`（`cmd/gocks`）。

**日志行为变更**：原先的 `[rule i/n] <scheme>://<addr>`、`forward target: ...`、`forward chain: ...` 三行合并为一行。

**验证**：`cmd/gocks` 覆盖各 scheme 的无链/有链/固定目标/认证标记与凭据不泄露；本地实跑 3 条规则（SOCKS5 经带认证的上游、TCP 转发、UDP 转发）输出符合预期；`go build ./...`、`go vet ./...`、`gofmt -l`、`go test ./...` 通过。

# 2026.11.17

## 日志非阻塞

修复 cmd.exe 下偶发的「程序假死」：日志原本同步写 stderr，且位于握手关键路径；cmd 的快速编辑模式用鼠标选中窗口文本时会挂起控制台写入，所有新建连接卡在打日志上，Ctrl+C 又被控制台当作「复制」而不产生 SIGINT。

- 新增 `internal/logging`：`Sink` 实现 `io.Writer`，日志先入有界队列（默认 1024 行，单行上限 8 KiB），由单个 goroutine 写入；队列满时丢弃并计数，输出恢复后追加一行 `[log] dropped N lines (console output stalled)`。`Write` 永不阻塞，也不返回错误。
- `Sink.Close(timeout)` 最多等待 300ms 完成落盘，超时即丢弃剩余日志；`main` 的 `log.Fatalln` 改为 `fatal`（写日志 → 限时 Close → `os.Exit(1)`），保证终端挂起时进程仍能退出。
- `config.Rule` 新增 `LogOutput io.Writer`（nil 回退 `os.Stderr`）；`main` 注入 sink 并 `log.SetOutput`，覆盖标准库全局 logger 与 `flag` 的 usage 输出。`Rule.Logger()` 签名不变。
- SOCKS5 CONNECT 的连接建立日志改到成功应答之后；HTTP CONNECT 的连接日志改到 200 应答之后，避免日志 I/O 拖延客户端握手。

**日志行为变更**：

- HTTP 代理的非 CONNECT 请求不再单独输出连接建立日志，仅保留请求完成日志。
- `udp://` 端口转发不再为每个请求-响应输出 `[UDP] a <-> b`，仅保留错误日志，高频 UDP 场景日志量显著下降。

**新增内部 API**：`internal/logging`（`New`、`Sink.Write/Close/Dropped`）、`config.Rule.LogOutput`。

**验证**：`internal/logging` 覆盖阻塞 writer 下 `Write` 不阻塞、队列满丢弃与汇总、顺序、`Close` 落盘与超时、关闭后写入、超长行截断、并发写入；`internal/config` 覆盖 `LogOutput` 注入与无标签前缀；`go build ./...`、`go vet ./...`、`go test -race ./...` 与 6 平台交叉编译通过。

## 单进程多监听规则

- `-L` 支持重复出现：连续多个 `-L` 共享紧跟其后的 `-F` 组；`-F` 出现在第一个 `-L` 之前时作为默认上游链。
- 新增 `@file` 参数文件（`config.ExpandArgs`），在 `flag.Parse` 前展开；支持 `#` 注释、单/双引号与行尾 `\` 续行，暂不支持嵌套引用。
- 新增 `internal/runner`：按 scheme 预绑定全部监听器（TCP/HTTP/SOCKS5/MIX 用 `net.Listen`，UDP 用 `net.ListenPacket`），全部成功后才开始服务；任一失败回滚已绑定端口；完全相同的监听地址在绑定前报错。
- 启动与运行日志增加 `[rule i/n]` 前缀；各代理/转发入口使用该规则独立的 `log.Logger`。
- `config.Config` 由 `Listen` + `Upstream` 改为 `Rules []Rule` + `Timeout`；新增 `config.Rule{Label, Listen, Upstream, Timeout}`，删除 `config.Config.Listen` / `config.Config.Upstream`（内部 API 破坏性变更）。
- 各入口由 `Run(ctx, cfg)` 改为 `Serve(ctx, rule, ln net.Listener)`；UDP 入口改为 `ServePacket(ctx, rule, pc net.PacketConn)`；`New(cfg)` 改为 `New(rule)`。
- `config.Load` 签名改为 `Load(*config.Flags, time.Duration)`；`config.UpstreamList` 由 `config.Flags` 取代。
- 新增启动期校验：`tcp://` / `udp://` 缺少 `/target`；`http://` / `socks5://` / `mix://` 带 `/target`；`udp://` 规则配置 `-F`；未知监听 scheme；规则数超过 `MaxRules`（64）。

**行为变更**：

- 重复 `-L` 从「最后一个生效」变为「每条规则独立监听」。
- `udp://` + `-F` 从「静默忽略」变为启动报错。
- 缺失或多余 `/target` 的配置从「运行时才失败」变为启动报错。

**验证**：`internal/config` 覆盖分段、兼容写法、默认链、错误与 `@file`；`internal/runner` 覆盖预绑定回滚、地址冲突、取消退出；本地端到端验证 4 条规则（2 条 TCP 经上游、1 条 SOCKS5 经上游、1 条 SOCKS5 直连）、`@file`、`udp` + `-F` 报错、端口冲突快速失败；`go build ./...`、`go vet ./...`、`gofmt -l`、`go test ./...` 通过。

# 2026.11.11

## 内部结构：配置注入与命名规范化

- 新增 `config.Config` 与 `config.Load(...) (Config, error)`，`main` 不再依赖全局 `ProxyConfig` / `ForwardChain`；`-L` / `-F` 解析失败由 `main` 统一 `log.Fatal`，不再在库函数内退出。
- `config.Url` 更名为 `Endpoint`，字段 `BindAddr` / `TranAddr` 更名为 `Addr` / `Target`；`ForwardList` / `BuildForwardChain` / `MaxForwardHops` 更名为 `UpstreamList` / `buildUpstream` / `MaxUpstreamHops`。
- `dialer` 改为 `dialer.New(upstream)` 实例，不再读取包级全局；各代理与端口转发入口统一为 `Run(ctx, cfg)`。
- `tunnel.TransportDataStats` / `TransportDataContextStats` 增加超时参数，删除可变的 `constant.TunnelIdleTimeout`。
- 命令行参数与运行时行为不变；外部可见错误信息中的 "forward hop" 改为 "upstream hop"。

## 可配置的通道空闲超时

新增 `--timeout` 选项，默认 `0`，表示通道不因空闲自动关闭。

`internal/constant/protocol.go` 将原 `IdleTimeout` 拆分为两个独立变量：

- `TunnelIdleTimeout`（默认 `0`，禁用）：仅用于 `internal/tunnel` 的 TCP 通道；任一方向有数据流动即刷新共享活动时钟，整条通道空闲满窗口才关闭。
- `UDPIdleTimeout`（保持 300 秒）：仅用于 SOCKS5 UDP ASSOCIATE 的会话回收，避免 `sessions` 与上游 UDP socket 永久滞留。

`cmd/gocks/main.go` 注册 `-timeout`（标准库同时接受 `--timeout`），`config.ParseArgsInfo` 增加超时参数并通过 `config.ValidateTimeout` 拒绝负值；启动日志打印生效值，`0` 显示为 `disabled`。

**默认行为变更**：升级后通道不再在 5 分钟空闲后自动断开。需要旧行为请显式传入 `--timeout 5m`。

`internal/tunnel/tunnel_test.go` 新增 `TestCopyHalf_IdleDisabled`；`internal/config/flag_test.go` 新增 `TestValidateTimeout`、`TestParseArgsInfoTimeout`。

# 2026.10.14

## HTTP代理问题修复

- IPv6 端口补全 proxy.go:99-113
新增 targetAddr：用 net.SplitHostPort 判断是否带端口（取代 strings.Contains(addr, ":")），net.JoinHostPort 拼接——裸 IPv6 如 2001:db8::1 现在正确补为 [2001:db8::1]:443。

- unknown-length 响应强制关闭 proxy.go:196-200
finishResponse 中：响应无 Content-Length 且无 chunked 框架时，body 只能由连接关闭界定，强制 shouldClose = true，不再让 HTTP/1.1 客户端挂起等 10s 超时。

- HTTP/1.0 客户端丢弃 chunked proxy.go:193-195
HTTP/1.0 客户端时 resp.TransferEncoding = nil：resp.Write 直接流式写出已解码 body（不缓冲整个 body 重编码），配合强制关闭界定 body；HTTP/1.1 客户端的 chunked 转发与 keep-alive 复用保持不变。

## 代理字节数统计

- handleConnectMethod（proxy.go:131）：改用 tunnel.TransportDataStats，隧道关闭后打印 [HTTP] [CONNECT] ... closed after ... (N bytes sent, N bytes received)，与 SOCKS5 日志格式一致

- handleProxyMethod（proxy.go:149）：由于 http.Request.Write/http.Response.Write 只返回 error，新增 countingWriter 包装统计发往上游的请求字节数和发回客户端的响应字节数，请求完成后打印耗时和双向字节

- 新增 countingWriter 类型（proxy.go:195）

- 日志字节数单位转化（netutil.go:29）

# 2026.10.12

## 连接级共享活动时钟

`internal/tunnel/tunnel.go`

- TransportDataContextStats 新增 var lastActivity atomic.Int64，传给两个 copyHalf goroutine 共享。
copyHalf 每次成功 Read 后 lastActivity.Store(now)（tunnel.go:148）；读截止时间改为基于 lastActivity.Load() + IdleTimeout（tunnel.go:137），而非各自 time.Now()。
- 读截止到期时（tunnel.go:165）：若共享时钟已被对端刷新使 deadline 仍在未来，则 continue 续期重读；只有整条连接真正空闲满 IdleTimeout 才返回 ErrIdleTimeout。
- 新增 ErrIdleTimeout 并纳入 isBenign，使空闲超时被视为正常关闭而非传输错误。
- 新增 isTimeoutErr 用 errors.As(err, &net.Error) 判定超时类错误。

`internal/constant/protocol.go`

- IdleTimeout 由 const 改为 var（仅运行时引用，安全），并更新注释说明现在是连接级语义。

`internal/tunnel/tunnel_test.go` 新增两个回归测试

TestCopyHalf_IdleRenewedByPeer：白盒验证静默方向在对端刷新时钟时存活多个 IdleTimeout 窗口，对端停止后才返回 ErrIdleTimeout。
TestTransportData_IdleSurvivesAsymmetricFlow：端到端验证单向下载流（持续 400ms，远超 100ms 测试用 IdleTimeout）不被切断，数据完整。

# 2026.10.1

代码精简重构，目标是消除「同一个决定写在多处」，每步后 `go build ./... && go vet ./... && go test ./...` 全绿。

## 删除死代码
- `proxy/http/auth.go`：`parseHeaders` / `checkProxyAuthorization`（旧的手写头部解析，无调用方），
  连带删除 `config.CRLF`
- `protocol/socks5`：`UserPassRequest.String`、`UserPassResponse.String`、`Request.String`、
  `Reply.String`、`UDPHeader.String` 五个无人调用的 `String()`
- `tunnel`：`FormatAddress`（无调用方）、`TransportDataContext`（生产走 `TransportDataStats`）
- `constant`：`CR`、`Socks5HandleBytes`、`MaxHeaderBytes`、`ProxyAgentHeader/Value`、`UdpReadBytes`
- `config`：`GatewayTimeoutResponse`（原名「备用」，实际从未接线）
- `protocol/socks5`：整条 `io.Reader/io.Writer` 流式编解码链（`Addr.ReadFrom/WriteTo`、
  `UDPHeader.ReadFrom/WriteTo`、`UDPDatagram.ReadFrom/WriteTo`）。生产路径只用
  字节切片版本（`Encode/Decode/Marshal/Unmarshal`），流式版本只有自己的单测在用，
  其中 `UDPDatagram.ReadFrom` 还带着未使用的 UDP-over-TCP 扩展。
  保留 `Addr.readBody`——`ReadRequest/ReadReply` 的精确分帧依赖它

## 消除重复
- 新增 `internal/server`：`Serve` / `ServeListener` 统一了 4 份逐字节相同的
  listen/accept/退避/优雅退出循环（socks5、http、mix、transport/tcp），
  并新增单测覆盖取消退出与 listen 失败
- `tunnel.ReaderConn` 与 `PrefixConn` 合并：`NewPrefixConn` 现在只是
  `NewReaderConn(io.MultiReader(bytes.NewReader(prefix), conn), conn)`，
  少一份 15 个 net.Conn 方法的转发样板
- `udpRelay`：`runDirect` / `runUpstream` 共用的客户端收包前奏（deadline、源 IP 过滤、
  解包、FRAG 校验）抽成 `readClient`
- `handleUDPAssociate`：5 处「回失败响应 + 关控制连接」模板收敛为 `failReply` + `defer`
- `proxy/socks5`：`writeReply` / `writeBndReply` / `writeBindReply` 三个回包工具合并为一个
- `proxy/http`：CONNECT 与普通代理的「补默认端口 → 拨号 → 502 → 日志」前奏抽成 `dialTarget`；
  EOF 过滤从两处收敛到 `isClientGone`
- 新增 `internal/testsupport`：测试用 SOCKS5 上游原本有 4 份独立实现，TCP echo 有 3 份；
  现在统一为 `Socks5Upstream(opts)` / `TCPEcho` / `SilentListener` / `ClosedAddr` /
  `TargetLog.Assert` / `AssertEcho` / `TCPServer`

## 消除冗余状态
- `config.Url` 的 `AuthInfo` 内嵌 + `AuthEnabled bool` + `HttpAuthHeader http.Header`
  三套认证表示合并为 `Auth *Auth`（nil 即不认证），`Auth.ProxyAuthorization()` 按需生成
  头部，不再需要手工同步 `AuthEnabled`
- 默认端口不再用 `strings.Contains(host, ".")` 猜：改用 `net.SplitHostPort`，
  顺带修掉 `localhost` 这类无点主机名被解析成无端口地址的问题
- 连接句柄从 `*net.Conn` 改回 `net.Conn`：`(*conn)` / `&conn` 是没有用途的间接层

## 顺带修复
- TCP 端口转发改为经 `dialer.DialTcpConnection` 拨号，因此 `-F` 上游链生效
  （此前只有 socks5/http 代理遵守 `-F`）
- UDP 端口转发：读缓冲移出循环并放大到 65535，报文不再被截断；每包复制后再交给
  goroutine，避免复用缓冲导致的数据竞争
- TCP 端口转发：`defer src.Close()` 与错误判断顺序修正，成功日志在传输前打印
- mix 分发：预读失败时关闭连接（此前泄漏），并用 `socks5proto.Version` 取代魔数 `0x05`
- `constant.IdleTimeout` 注释写明它同时作用于数据中继（空闲 5 分钟断开）

## 结果
- 应用代码 3022 → 2830 行（−192，−6.4%，未含新增的 `internal/server` 50 行与
  `internal/testsupport` 244 行）
- 测试代码（含新抽取的 `testsupport`）3679 → 3459 行（−220，−6.0%）
- 合计 6701 → 6289 行（−412，−6.1%）；`go test -race ./...` 全部通过

# 2026.9.30

重写 SOCKS5 实现，按阶段提交，每个阶段附带单元测试。

## 新增：internal/protocol/socks5 编解码层
- 方法协商、RFC1929 认证、地址（IPv4/IPv6/域名）、请求/响应、UDP 报文
    
  全部基于 `io.ReadFull` 精确分帧，不再假设「一次 Read 拿到整包」
- 服务端握手 `ServerHandshake` + `Selector` 抽象（NoAuth/UserPass，强制认证，常量时间比较），
  无法协商时按 RFC1928 回 `0x05 0xFF`

## 修复的原实现缺陷
- 握手：忽略 NMETHODS/METHODS、从不回 NoAcceptable；认证单次 Read 解析分片失败；
  账号密码用 `==` 明文比较；mix 预读首包被丢弃
- 请求：单次 `Read(256)` 解析，分片/IPv6/域名请求失败，且会吞掉紧跟请求的载荷；
  非法 CMD/ATYP 不回响应
- CONNECT：BND 地址硬编码 `0.0.0.0:0`；失败一律回通用错误码
- BIND：两次响应都回监听地址；同步 `Accept` 无超时、不感知控制连接关闭；IPv6 下 `To4()` 为空
- UDP ASSOCIATE：只处理一个包、把 SOCKS5 头一起发给目标、从不回响应、域名当裸 IP、
  无客户端 IP 过滤、不感知 TCP 关闭
- 上游 client：固定读 10 字节解析响应，IPv6/域名响应会污染隧道流
- 传输层：目标不支持 CloseWrite 时另一方向阻塞到空闲超时；无法取消
- 配置：借用 `Socks5Auth []byte` 充当认证开关
- 生命周期：listen 失败 `Fatal`/`Panic`、accept 永久错误忙循环、无信号处理

## 阶段划分
1. Phase 0：codec 包 + 单测
2. Phase 1：握手协商/认证 + `PrefixConn` 预读透传
3. Phase 2：请求帧精确解析 + 不支持命令/地址类型的响应码
4. Phase 3：CONNECT 真实 BND 地址 + REP 错误映射
5. Phase 4：BIND 两阶段响应/对端地址/控制连接监控/等待超时
6. Phase 5：UDP ASSOCIATE 完整中继（过滤/头剥离重建/域名解析/生命周期）
7. Phase 6：上游 SOCKS5 client 用 codec 重写 + `DialSocks5UDPAssociate`
8. Phase 6b：UDP 关联经上游转发
9. Phase 3.5：传输层半关闭/完整关闭回退/context/字节统计
10. Phase 8：独立 `AuthEnabled`、优雅退出 + accept 退避、CONNECT/BIND 字节与耗时日志

## 测试
- `internal/protocol/socks5`：codec 往返/分片/截断/精确分帧、握手协商与认证
- `internal/proxy/socks5`：握手、CONNECT（BND/REP/域名/预读载荷）、BIND（两阶段/中止）、
  UDP（往返/域名/FRAG/终止/走上游）、优雅退出
- `internal/forward`：上游 client（认证/IPv6·域名响应/拒绝/UDP associate）
- `internal/tunnel`：半关闭、完整关闭回退、context 取消、双向字节统计
- `internal/netutil`：`Sleep`
- `go build ./... && go vet ./... && go test ./...` 全部通过

# 2026.9.21

1. Keep-Alive 连接复用 (http/proxy.go)
在同一条 TCP 连接上依次处理多个 HTTP 请求。使用 http.ReadRequest/http.ReadResponse 正确解析请求/响应边界，通过 shouldCloseConnection 判断 HTTP/1.0 和 HTTP/1.1 的 Connection 头语义。

2. 请求头规范化处理 (http/proxy.go)
删除 Proxy-Authorization 和 Proxy-Connection 等 hop-by-hop 头，避免泄露给目标服务器
添加 Via: 1.1 gocks 头，遵循 RFC 7230 代理头规范
CONNECT 响应添加 Proxy-Agent: gocks 头

3. TransportData 修复 (utils/proxy.go)
goroutine 泄漏：等待两个方向都完成，通过 CloseWrite 半关闭通知对端
idle timeout：新增 copyWithIdleTimeout，每次读取前设置 300s 超时，防止空闲连接永久挂起
新增 ReaderConn/PrefixConn 类型，支持 bufio.Reader 缓冲数据和 mix 模式预读数据的透传

4. 错误响应规范化 (http/proxy.go, global/vars.go)
目标连接失败时返回 502 Bad Gateway（含 Connection: close），而非静默关闭。新增 GatewayTimeoutResponse 备用。

5. 首包读取改进 (http/proxy.go)
用 http.ReadRequest 替代固定 512 字节单次 Read，自动循环读取直到请求头完整（\r\n\r\n），支持任意大小的请求头。

6. 安全性改进
常量时间密码比较 (http/auth.go)：使用 crypto/subtle.ConstantTimeCompare 防止时序侧信道
上游拨号超时 (forward/http.go)：net.DialTimeout + SetDeadline 防止挂起
测试验证（11 个测试全部通过）
基本HTTP代理、Keep-Alive 连接复用、CONNECT 隧道
认证（407/200）、Proxy-Authorization 删除、Via 头添加
502 错误响应、常量时间比较、TransportData 无泄漏
