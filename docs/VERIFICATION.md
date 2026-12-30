# P00–P03 本地验收记录

起点是 GitHub 上已核对的 [main 9363192](https://github.com/Chajian/openremote-secrets/commit/936319200c5c38a5dfb4808abe78ea0927ff1cfd)。开发分支 feat/standalone-p00-p03 的验证范围为 Linux、Node.js 24.24.0、独立 SQLite、合成数据和仅回环网络的目标。浏览器为 Chromium 158.0.8127.0 手机视口，使用虚拟 CTAP2 验证器及短期本地 TLS。服务构建未引入 Core、Agent 或 MCP。验收定义参见[实施计划](PLAN.md)和 [Issue #1](https://github.com/Chajian/openremote-secrets/issues/1)。

## 可复现命令

    npm ci --ignore-scripts --no-audit --no-fund
    npm test
    npm run test:poc
    npm run test:production
    npm run openapi -- --check
    CHROMIUM_EXECUTABLE=/path/to/chromium npm run test:browser

此环境的 Playwright CDN 返回 403。浏览器测试实际使用从 npm 获取、独立于项目依赖的 Chromium 运行时。公网请求、生产 KMS、共享构建机、真实项目和设备未纳入测试。

## G0 记录

| 用例 | 本地结论和脱敏证据 | 仍待验证 |
|---|---|---|
| T03 | 通过本地模拟。KMS 连续拒绝触发断路，过载拒绝新调用，半开只放行一次且无重试。见 [服务测试](../test/service.test.mjs)。 | QA KMS 真实拒绝、超时、节流以及集成反向核验。 |
| T05 | 通过独立模式本地用例。拒绝远控 Bearer、无会话的审批链接和不同 owner 的查阅，猜测的任务号不泄露记录。见 [服务测试](../test/service.test.mjs) 和 [浏览器测试](../test/browser.spec.mjs)。 | Core 客户端受众、临时支持设备、撤销与重授权兼容。 |
| T06 | 通过本地用例。拒绝错误 origin、缺 CSRF、未知参数、批准重放和密钥轮换前的批准。WebAuthn 注册、登录和交易确认使用 Chromium 实际签名。见 [服务测试](../test/service.test.mjs) 和 [浏览器测试](../test/browser.spec.mjs)。 | 尚未覆盖真实手机回调、浏览器壳、备用实体通行密钥和 Chat 跳转。备用虚拟通行密钥的登记、登录与旧验证器停用已通过。 |
| T07 | 通过本地用例。100 次领取在 4 个 SQLite 连接中同时发起，1 次获准。不同摘要的同键与同目标的新键分别拒绝。真实工作进程收到 SIGKILL 后，记录恢复为 UNKNOWN，队列无重发。见 [服务测试](../test/service.test.mjs)。 | 真实 GitLab 副作用和回执对账。 |
| T08 | 通过本地扫描。成功流程的合成标记在 SQLite、WAL、备份、审计、元数据、结果及浏览器回显的命中计数为 0。篡改密文及错误环境、租户、所有者或版本均拒绝。见 [服务测试](../test/service.test.mjs) 和 [浏览器测试](../test/browser.spec.mjs)。 | 完整 N05 的生产代理、CloudTrail、转储和集成日志。 |
| T14 | 通过本地常规在线备份恢复。恢复库与原库隔离，保留待办记录、失效旧批准和会话并停用快照中的活动凭据，错误环境无法开启。合成演练为毫秒级，未测生产规模。见 [服务测试](../test/service.test.mjs)。 | QA 托管 KMS 和备份存储的 RPO/RTO。 |
| T16 | 本地部分通过。异常、超量字段和畸形结果不泄露，执行不明进入 UNKNOWN，之后不重复调用。见 [服务测试](../test/service.test.mjs)。 | 真实上游 429、5xx、连接超时及 TLS 证书轮换。 |
| T21 | 通过本地独立闭环。在空白目录安装生产依赖后启动真实入口，健康/就绪、网页及通行密钥脚本可用。浏览器测试完成引导、登记录入、申请审批、受控动作、查结果、重启、替换和停用，记录的非本地请求为 0。见 [启动冒烟](../scripts/smoke.mjs) 和 [浏览器测试](../test/browser.spec.mjs)。 | 实体手机、云上镜像与正式 QA 网络。 |
| T22 | 通过本地用例。两个浏览器会话的并发登记完成测试仅创建一个所有者，旧窗口和过期会话拒绝，无自动重开，冻结后会话失效。见 [服务测试](../test/service.test.mjs) 和 [浏览器测试](../test/browser.spec.mjs)。 | 丢失所有实体验证器的人工演练。 |

T01、T02、T04、T15、T20、T23 属于集成门槛，本轮未运行。T09–T13、T19 的真实目标条件均未具备。

## P01 决策单

| 路径 | 合成 PoC 的结果 | 真实路径状态及所需前置 |
|---|---|---|
| S1 | A1 通过。本地 SSH 使用真实公钥认证和主机固定指纹，错误主机、错误用户密钥及非固定模板拒绝。 | 受阻。网络所有者需批准专网或堡垒机，提供独立确认的主机指纹及只读 QA 登录身份。 |
| S2 | A2 局部通过。真实本地 SSH 公钥认证，模拟先绑定再批准，替换密钥、连接代次或重复领取拒绝。 | 受阻。设备 W、Core 连接代次与回执关联、父进程退出和端到端出站隔离未验证。保持关闭。 |
| R1 | B1 本地通过。测试项目关系可幂等新增、撤回仅清理该关系，源项目未变；权限拒绝用合成请求验证。 | 受阻。GitLab 项目归属、locked 状态、共享信任与现网权限需在两个一次性 QA 项目确认。 |
| R2 | B3 模型验证了创建、交付、加载三种阶段标记的回执丢失会冻结，重复键和换键都不重发。未执行 B2。 | 受阻。需要获准的 macOS 专用 GUI 身份、隔离 Runner 管理进程、证明安全的令牌输入路径，以及独立项目和管理器 ID。保持关闭。 |

复现见 [SSH PoC](../test/poc/ssh.test.mjs) 和 [GitLab PoC](../test/poc/gitlab.test.mjs)。GitLab 测试只是本地协议和状态模拟。实际凭据交付、配置重载和隔离强度需要获得 QA 条件后验收。

## 差异与后续

- 规格中的 Node.js 候选栈落实为 Node.js 24 ES 模块、Fastify 和运行时内置 SQLite。SSH 私钥录入当前仅接受未加密的 PKCS#8 PEM。持久化审批在独立服务中完成。Core 原授权引用的实现和重启语义留给 P04，旧引用续期不在设计范围。见 [SPEC](SPEC.md) 与 [生命周期实现](../src/requests.mjs)。
- 独立 HTTPS 浏览器会话为统一入口。部署进程只接受 AWS 托管 KMS 的实例角色。测试用密钥环和合成目标未打包进生产镜像。真实 KMS 未调用。经过批准的 QA IAM、域名、磁盘和网络是下一轮前置。见 [KMS](../src/kms.mjs)、[Dockerfile](../Dockerfile)和[运行手册](RUNBOOK.md)。
- P04 原 MCP 适配、P05 真实 SSH、P06 GitLab Runner 执行器及 P07 灰度和回退待后续。实体 iOS Safari、Android Chrome、Chat 跳转、实际镜像构建、真实证书轮换及完整 N05 需要相应环境验收。见[实施计划](PLAN.md)。
