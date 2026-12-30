# P04–P06 本地验收记录

Secrets 从 [P00–P03 草稿 PR #2](https://github.com/Chajian/openremote-secrets/pull/2) 的 4d6a531 开始，分支 feat/p04-p06-executors。Core 从 [master a8cef23](https://github.com/Chajian/openremotedesktop/commit/a8cef23ee41a57562fe17bad94277327384ea068) 开始，分支 feat/optional-secrets-adapter。验证使用 Linux、Node.js 24.24.0、Core 的 pnpm 10.12.3、临时 SQLite、合成凭据与本地目标。联测从原 /mcp 发起，同一测试进程中的两个服务实例分别通过实际双向 TLS 监听通信。Core 实例重建模拟进程代次变化。单独的 Chromium 手机视口测试操作真实虚拟 WebAuthn 验证器，双服务用例单独隔离验证审批状态流。旧 Agent、DC、WSS、安装器、配对及旧工具 Schema 的源码未改动。

## 实测

| 检查 | 本地结果 |
|---|---|
| Core 原基线 pnpm test:run | 883 通过。 |
| Core 分支 pnpm test:run、pnpm typecheck、pnpm test:e2e | 884 通过、类型检查通过、29 个端到端测试通过。 |
| Secrets npm test、npm run test:poc | 13 和 4 通过。 |
| Secrets npm run test:browser、npm run test:production、npm run openapi -- --check | Chromium 流程、干净目录生产依赖启动和契约检查通过。 |
| 跨仓库 [core-e2e](../test/core-e2e.mjs) | 两侧 TLS 链路、原 MCP、丢回执的同键重取、跨主体拒绝、PKCE、审批和执行、Core 重启、KMS 模拟拒绝和 Secrets 停机下的隔离通过。 |

从两个相邻检出目录运行跨仓库联测。先按 Core packageManager 安装锁定依赖，再在 Secrets 安装锁定依赖：

    ODR_CORE_CHECKOUT=/absolute/path/to/core node --import /absolute/path/to/core/node_modules/tsx/dist/loader.mjs --test test/core-e2e.mjs

加 ORS_LOAD_TEST=true 运行本地负载段。实测扩展关闭和 Secrets 宕机各 1,000 次普通 MCP 调用均成功。P50/P95/P99 分别为 27.80/112.79/161.86 毫秒和 26.55/49.50/101.58 毫秒。该组为合成的顺序 HTTP 注入检查，单组未持续 15 分钟，也没有真实进程与设备负载。生产性能门槛未验证。

## 验收分级

| 用例 | 本地结论 | 尚未验证 |
|---|---|---|
| T01、T02、T04 | 扩展关闭时无新增工具，启用时旧 Schema 与基线逐项相同。Secrets 停机时普通调用和工具目录正常。用本地 TLS 验证超时、429、503、每主体上限和半开探测。 | 实际冷启动部署、生产 DNS/证书故障、两版本三平台设备矩阵和客户端缓存刷新。 |
| T03、T05、T06 | KMS 模拟拒绝阻止动作，并可继续查失败状态。跨主体、无当前 Core 浏览器确认、错误 origin、无 CSRF、过期引用及回调重放均拒绝。 | QA 真实 KMS 与所有兼容客户端和实体通行密钥。 |
| T07、T08 | 4 个 SQLite 连接竞争 100 次，1 次有效领取。SIGKILL 后未知任务不重发。旧回执或新键均不能绕过同一外部 R1 关系锁。本地密文、结果、审计与数据库的合成明文检查通过。 | 生产追踪和 N05 全部位置。 |
| T09 | 实际回环 SSH 分别验证正确主机、错指纹、限幅、固定磁盘模板和取消连接。 | 批准的企业 SSH 路由及目标上的独立 ForceCommand 策略。 |
| T10、T19 | P01 本地 PoC 验证临时公钥认证及代次绑定，未启用 S2 实现。 | W 设备会话、父进程离开、真实中转网络和端到端关闭。 |
| T11 | 本地 HTTPS GitLab 模拟验证锁定和不同信任域拒绝、写前查、回执丢失冻结、仅查询对账及已存在关系不重复写。 | 真实 GitLab 角色、项目、权限和版本兼容。 |
| T12、T13 | 未执行 R2 注册，功能保持关闭。 | 独立 macOS GUI 管理身份、实际注册交付、重载、重启、管理器 ID 和隔离证明。 |
| T14、T15 | 本地 SQLite 常规恢复通过。关闭适配器时旧工具目录与基线一致。 | 正式发版、相容回退和首次发布时的连线窗口。SQLite 快照回退专项不在范围。 |
| T16 | 本地验证 429、503、超时、畸形和超量结果以及未知状态，普通调用保持可用。 | 真实上游网络与证书轮换。 |
| T20 | 本地实测回执未绑定 503。Core 重启后已登录的本人可查询 200 EXPIRED，旧单批准 410，旧 MCP 查询隐藏。已领取的崩溃不明状态由本地 SIGKILL 测试覆盖。 | Core 多副本及真实跨网络故障。 |
| T21、T22、T23 | 独立启动和浏览器闭环通过。双仓库联测使用显式关联、原 Core 会话和单独的 Secrets 本地会话，账号不按名称合并。 | 实体 iOS/Android、Chat 跳转、正式上游和生产依赖隔离演练。 |

## 发布状态与设计差异

P04 的内部请求和查询通过 JSON POST 在相互认证的私网端口传输，浏览器仍用独立公开入口。一次性授权引用留在原 Core 进程内。为避免混淆“确认丢失”和“不同实例未命中”，每个回调地址只路由到唯一实例。恢复可见性需要当前 browser webRef 和本地通行密钥会话。手机端显示安全执行结果，MCP 返回状态。参见 [内部契约](../contracts/core-v1.md)。

S1 与 R1 的默认开关均为关。S2 与 R2 不进入执行表。实际部署需要获准的私网、专用 mTLS、真实 KMS QA 密钥及 IAM、受限 SSH 账号和一次性 GitLab 项目。R1 对账只核对关系。若目标策略或关联凭据已经变更，历史 UNKNOWN 状态交给上游管理员核实。P07 灰度、真实兼容、证书轮换、运维 SLO 和回退仍待验证。参见 [运行手册](RUNBOOK.md) 和 [实施计划](PLAN.md)。
