# P12 隔离 Runner 注册验证

P12 增加仅供本仓库 QA 使用的 Linux 注册 worker。产品执行目录、Core 接口、Agent 和生产镜像均无改动。`SSH_RELAY` 与 `RUNNER_PROVISION` 仍无可启用的执行器。 [执行目录](../src/executors/catalog.mjs) · [生产镜像](../Dockerfile) · [原 S2/R2 门槛](VERIFICATION-S2-R2.md)

## S2 旧 Agent 边界

Core 的连接表可钉住实际 WSS socket，因而可以确认回执来自当前连接，并在连接被替换时拒绝旧回执。现有 Agent 交付普通工具或操作结果。操作完成状态允许保留并在重连后报告，Desktop Commander 调度也不提供独立 SSH 进程的身份或关闭证明。Core 增加 nonce 或固定操作名仍不能证明临时密钥由受保护进程生成，也不能保证旧 Agent 或其子进程异常退出时终止已有 SSH 会话。

旧 Agent 不附加可信组件时，S2 继续关闭。需要在批准的目标网络内执行只读 SSH 时，可另行部署独立 Secrets 实例使用现有 S1，采用固定目标和指纹。这个部署选项需要单独许可。若确需 S2，后续要先批准每台设备的独立 worker 身份及安装方式，并验证受保护的密钥生成、原连接绑定、限定出口和独立会话生命周期。 [Core 连接表](https://github.com/Chajian/openremotedesktop/blob/1618ac10bc5d16c0cb82e7a776eca6588e259128/apps/server/src/relay/connection-registry.ts#L9-L77) · [Agent 分发与回执](https://github.com/Chajian/openremotedesktop/blob/1618ac10bc5d16c0cb82e7a776eca6588e259128/apps/agent/src/relay/relay-client.ts#L330-L451) · [SSH-02](SPEC.md#71-内网-ssh)

## R2 夹具边界

- [QA worker](../test/poc/runner-worker.mjs)要求 Linux x86-64、非 root、私有文件掩码 `077`、网络命名空间仅有回环接口、固定回环 HTTPS 源、固定证书摘要以及经过校验的 GitLab Runner 18.8.0 官方二进制。worker 无公开监听器，夹具只在自身回环地址监听。
- worker 仅处理形如 `glrt-p12-fixture-` 的合成令牌。固定命令限 `register`、`verify`、`unregister`，通过匿名标准输入提供令牌，丢弃 CLI 标准输出和错误输出。只使用独占 0700 目录与同一目录中的私有 Runner 配置和 SQLite 日志。固定 Docker executor 用于生成注册配置。本用例不启动 Runner 接单，也不挂载 Docker socket，不提供任意命令或任意路径入口。
- 写入前将预创建的夹具项目和 Runner 绑定到日志中的唯一槽位。SQLite 持久化意图先于启动注册或注销命令。同键只能返回记录状态，新键不能接管已有槽位。记录状态后缀为 `_RECORDED`。只有显式重新读取项目和管理器并核对本地配置和 system ID，才返回现场核验结果。响应丢失保持 `UNKNOWN`，对账只发 GET。若远端管理器已移除但私有配置仍保留令牌，维持 `UNKNOWN`。
- 实际清退要求项目、Runner、此前登记的 manager ID、system ID 和私有配置一致。模拟错误项目、错误管理器、错证书摘要及非回环连接均应拒绝。夹具明确区分实际 CLI 的注册命令和可能由官方二进制发起的内部 HTTP 重试。worker 不自动重发注册或注销命令。 [测试](../test/poc/runner-worker.test.mjs) · [GitLab 注册文档](https://docs.gitlab.com/runner/register/) · [版本校验表](https://gitlab-runner-downloads.s3.amazonaws.com/v18.8.0/release.sha256)

## 接入前的决策

真实 R2 尚缺一台独立运行身份和受保护文件所有权均已获批准的 QA worker，以及专用 GitLab 项目。P12 的所有权和文件模式检查只覆盖当前容器。运行身份仍可改写自身文件，无法抵抗同 UID 恶意进程、掌握宿主等价权限的一方或回滚 SQLite 快照。真实环境还需验证不可替换的镜像和启动项、独立运行身份、限定上游出口、日志持久性和恢复对账。不能复用现有 Runner 的配置、system ID 或管理权限。

真实接入时，Secrets 身份和批准仍走现有 RequestQueue。该队列已有单次 `beforeWrite`、`confirmWrite`、设备和来源约束及 `UNKNOWN` 冻结。应扩展为分阶段的目标绑定和持久化完成证明，并在每次敏感写入前复核原授权。交付走受认证的独立管理通道。当前夹具从预创建 Runner 开始，`POST /user/runners` 创建仍只有之前的 PoC，未连接到本 worker。真实 token 轮换、运行中隔离、实际作业及 macOS GUI Runner 均待另行验证。 [队列写入意图](../src/requests.mjs#L319-L386) · [R2 规格](SPEC.md#72-gitlab-runner)

## 运行方法

本地运行 `node --test test/poc/runner-worker.test.mjs`，核对独占日志、抢占和文件权限。无兼容二进制时实际 CLI 用例显式跳过。实际用例只在专用、非特权、断网 Linux 容器内执行。提前下载并校验官方 Runner 后，移除容器外部网桥，运行 `umask 077`，再设置 `ORS_QA_RUNNER_BINARY` 指向待测试二进制。OpenSSL 可通过 `ORS_QA_OPENSSL` 指定。默认测试运行不启用任何产品执行器。

最终隔离用例 6/6 通过，包含 2 项日志测试和 4 项官方 CLI 测试。默认 PoC 运行通过 12 项，显式跳过上述 4 项官方 CLI 测试。服务回归 13/13，OpenAPI 检查、生产依赖冒烟和默认关闭断言通过。
