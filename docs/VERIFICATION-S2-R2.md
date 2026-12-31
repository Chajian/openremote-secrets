# S2 与 R2 隔离验证

以 [Secrets 草稿 PR #3 的 c441d788](https://github.com/Chajian/openremote-secrets/commit/c441d7881363dca38be340f284e94cd77a22596c) 为基线，核对 [Core 草稿 PR #26 的 d3824f43](https://github.com/Chajian/openremotedesktop/commit/d3824f430b55b14ec2f426aac153dfb2892747a9) 中的现有协议。两项均只在回环网络运行合成 PoC。服务执行表没有 S2 或 R2，生产镜像不包含测试代码，Core 和 Agent 无提交。参见 [执行表](../src/executors/catalog.mjs)、[镜像构建](../Dockerfile) 和 [原 P04–P06 验证](VERIFICATION-P04-P06.md)。

## S2 临时中转

| 项目 | 本地结果 |
|---|---|
| T10 密钥和批准绑定 | Ed25519 签名覆盖 Core、设备、连接代次、操作 ID、批准摘要、目标、端口、内外主机指纹、随机挑战、截止时间与临时公钥指纹。随机挑战和公钥均来自本地夹具。改任一批准字段、替换公钥或签名者、重用签名、证明已过期、连接代次变化均拒绝。 |
| T10 SSH 核销 | 实际回环 SSH 在验证同一临时公钥的 SSH 会话签名后才核销。未签名公钥探测不核销。两次并发连接仅一次成功。错误外层主机指纹、错误操作 ID 及再次尝试均拒绝。 |
| T10、T19 连接退出 | 夹具拒绝正向和反向 SSH 转发。模拟控制连接断开或租约超时，服务端关闭实际回环 SSH 连接，随后重连失败。 |

证据见 [SSH PoC](../test/poc/ssh.test.mjs)。该夹具由测试进程提供受信设备、代次与批准数据。它验证目标标识和内层主机指纹进入证明，也保留独立 S1 主机固定指纹回归。S2 的生产中转路径、隔离网络出口、内层目标连接、父进程异常退出及其子进程清理均未验收。

旧 Agent 兼容候选方案可由 Core 选择且只派发固定的本机模板，并钉住实际 WSS 连接对象、设备与请求 ID。原 broker 已提供请求和连接关联，收到的操作结果仍需核对发起连接。恢复路径允许 Agent 把完成结果发到重连后的连接，S2 在连接替换后应丢弃该结果。现有操作与取消没有受保护的 S2 工作进程来源证明或强制清理保证。原工具调用委派给 Desktop Commander，取消可能只结束等待。批准前需验证独立保护的固定模板与临时密钥生成、其与原连接的可信回执关联、只达批准目标的出口以及独立看护和异常清理。参见 [Core broker](https://github.com/Chajian/openremotedesktop/blob/d3824f430b55b14ec2f426aac153dfb2892747a9/apps/server/src/relay/request-broker.ts#L61-L185)、[Agent 结果恢复与连接生命周期](https://github.com/Chajian/openremotedesktop/blob/d3824f430b55b14ec2f426aac153dfb2892747a9/apps/agent/src/relay/relay-client.ts#L330-L451) 和 [Agent 工具分发](https://github.com/Chajian/openremotedesktop/blob/d3824f430b55b14ec2f426aac153dfb2892747a9/apps/agent/src/requests/tool-dispatcher.ts#L33-L63)。

## R2 独立 Runner

| 项目 | 本地结果 |
|---|---|
| T12 隔离和既有配置 | 合成管理端未通过隔离预检，SQLite 无预约，三个写阶段均未调用。通过模拟预检后，交付夹具拒绝非专用目标，已有 Runner 记录保持原样，同一专用配置的第二次写入被拒绝。 |
| T13 未知结果 | 模拟 GitLab 创建成功后实际断开回环 HTTPS 响应。另用独立夹具模拟交付、加载完成后分别丢失回执。三阶段都在调用前将意图写入 SQLite。关闭并重新打开 SQLite 后，原请求键与同目标的新请求键均无法发起第二次写入。 |
| T13 只读核实 | 创建响应丢失时，唯一匹配的目标项目与关联标识仍只得到凭据需人工恢复的结果。交付完成但未观察到加载，保持未知。加载后的核实要求 Runner 确实只属于目标项目，固定注册管理端与模拟 GitLab 的 manager ID 和 system ID 一致，且 manager 在线。重复相关记录、错误项目或管理器均保持未知。 |
| T08 本地材料 | SQLite 文件中的合成认证令牌命中计数为零，Runner 模拟配置仅在进程内存中。 |

证据见 [R2 PoC](../test/poc/runner-registration.test.mjs)。GitLab 模拟使用已固定证书的回环 HTTPS，交付与加载由内存夹具模拟。真实安全交付、操作系统隔离、GUI 用户会话、进程重启与配置重载、轮换、上游撤销和清退尚未验收。

实测应在专用测试项目和隔离机器上复用事前批准的管理通道，预检专用的运行身份、配置及启动项权限、GUI 登录环境和目标 GitLab 版本。GitLab 在 macOS 以当前登录用户的 LaunchAgent 运行，因此同一登录身份下另建目录无法建立所需权限隔离。须先证明普通 Agent 和不受信作业无法获取同等权限，验证固定注册流程有受保护的令牌输入路径，并且能用只读查询核实项目、Runner 和 manager。参见 [GitLab macOS 安装](https://docs.gitlab.com/runner/install/osx/)、[Runner 注册](https://docs.gitlab.com/runner/register/) 和 [Runners API](https://docs.gitlab.com/api/runners/#list-all-runners-managers)。

## 发布判定与复现

S2 与 R2 保持关闭。T10、T12、T13 和 T19 的实机门槛仍待验证，所需条件参见 [实施计划](PLAN.md) 和 [规格](SPEC.md)。

```sh
npm ci --ignore-scripts --no-audit --no-fund
npm run test:poc
npm test
npm run openapi -- --check
npm run test:production
CHROMIUM_EXECUTABLE=/path/to/chromium npm run test:browser
```

本地已通过 10 个 PoC、13 个服务回归、1 个 Chromium 手机视口回归、OpenAPI 契约检查和独立生产依赖启动冒烟。测试使用 Linux、Node.js 24.24.0、Chromium 158.0.8127.0、临时 SQLite、回环 SSH/HTTPS 和合成凭据。
