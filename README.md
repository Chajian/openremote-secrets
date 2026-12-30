# OpenRemote Secrets

A self-hosted credential service with mobile approvals and an optional OpenRemote integration.

**Status — standalone implementation preview.** Use synthetic data for local verification. QA and release gates are tracked in the verification notes.

## 项目目标

手机浏览器管理凭据，为指定目标批准一次操作。首批场景包括受限 SSH 查询、分配已有的 GitLab Runner 和在隔离环境注册新 Runner。长期凭据不得进入聊天、普通远程命令或工具结果。

| 设计模式 | 使用方式 | 依赖 |
|---|---|---|
| 独立运行 · 默认 | 内建本地通行密钥账户，网页发起、审批和查结果 | 服务本身、HTTPS、持久存储、密钥管理服务，以及获准的目标网络。无需 OpenRemote、Agent 或 MCP |
| 可选集成 | 在现有 OpenRemote MCP 中申请和查询，通过手机确认 | 仅集成路径使用 Core 身份。旧设备中转另行验证且默认关闭 |

独立版的构建与验收必须能在无法访问 OpenRemote 的环境完成。集成服务中断时，普通远控和本地凭据管理应分别保持可用。完整条件见实施计划 T19–T23。

## 设计文档

- [产品与技术规格](docs/SPEC.md)　服务边界、身份、接口、审批、SSH 和 Runner。
- [实施与验收计划](docs/PLAN.md)　工作包、测试矩阵、灰度与失败处理。

本版已纳入临时公钥先绑定再审批，以及 Core 重启时保留任务记录并重新核验权限。集成与上游场景的验收状态见本地验收记录。

## 参与评审

提交设计建议时注明涉及的规格章节、前提、风险及可验证的改进。公开内容只使用虚构标识和合成样本。请勿在公开 issue、提交或截图中包含真实密钥、内网地址、配置文件或用户信息。

## License

[Apache License 2.0](LICENSE)

## 独立服务 P00–P03

本分支增加 Node.js 24 独立服务、SQLite、WebAuthn 和 AWS KMS 信封加密。通过测试入口验证合成目标的凭据录入、审批与回查。部署、测试和限制见[运行手册](docs/RUNBOOK.md)、[本地验收](docs/VERIFICATION.md)和 [OpenAPI 3.1](contracts/openapi.json)。

P04–P06 的本地实现增加可选 Core 适配、固定目标 SSH 查询与已有 Runner 分配。真实环境仍需验证。参见 [P04–P06 验收](docs/VERIFICATION-P04-P06.md)。
