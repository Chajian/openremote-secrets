# 独立服务运行手册

## 本地验证

使用 Node.js 24、npm、OpenSSL 和支持 WebAuthn 虚拟验证器的 Chromium。各测试只使用合成值、短期自签名本地证书和随机临时目录。测试密钥环为进程内生成。浏览器测试不添加系统证书信任。

    npm ci --ignore-scripts --no-audit --no-fund
    npm test
    npm run test:poc
    npm run test:production
    npm run openapi -- --check
    npx playwright install chromium
    npm run test:browser

已有 Chromium 可通过 CHROMIUM_EXECUTABLE 指定其绝对路径。浏览器测试使用本地 CDP 虚拟验证器。若只验证运行依赖，使用 npm ci --omit=dev --ignore-scripts 并参阅镜像的构建文件。

## QA 配置

使用专用实例身份、数据盘和域名。以 [.env.example](../.env.example) 为模板设置 QA 值。PUBLIC_ORIGIN 必须与用户地址栏 HTTPS origin 一致。为每个部署生成新的 TENANT_ID UUID。应用 HTTP 端口应限可信的同机反向代理。代理、日志和诊断系统不得记录请求正文、Cookie 或认证响应。样例见 [Compose](../deploy/compose.yaml) 和 [Caddy](../deploy/Caddyfile)。

镜像内应用用户 UID 1000。由该用户持有专用数据目录并限制目录权限。镜像使用固定 Node 小版本，发布时记录构建结果和镜像摘要。限制实例元数据访问为专用工作负载，配置 IMDSv2 required。按 [IAM 示例](../deploy/aws-iam.example.json) 为 QA Key ARN 授予 GenerateDataKey 和 Decrypt，另配置匹配的密钥与端点策略。生产与 QA 使用独立运行和密钥权限。镜像只打包部署运行文件，不打包测试入口。

参考 [AWS JS Encryption SDK](https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/js-examples.html)、[KMS 加密上下文](https://docs.aws.amazon.com/kms/latest/developerguide/encrypt_context.html) 和 [EC2 IMDSv2](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html)。

## 启动、引导与应急冻结

加载 QA 配置后启动单实例。原生运行使用 npm start。Compose 使用 docker compose --env-file .env -f deploy/compose.yaml up --build -d。GET /readyz 读取本地数据库和已知的 KMS 状态。服务刚启动时，尚未实际加解密。服务故障和依赖错误使用固定错误码。

在可信交互终端运行 npm run admin -- bootstrap。用容器时执行 docker compose --env-file .env -f deploy/compose.yaml exec secrets node src/main.mjs bootstrap。在目标站点输入一次性代码并注册第一枚通行密钥。避免把代码交给日志、录屏或聊天。请登记独立备用验证器，再用它另开会话确认可用性。会话默认 15 分钟闲置、最长 8 小时。登出撤销当前会话和其未领取批准。停用验证器撤销其关联会话。

遗失全部验证器时从可信终端执行 npm run admin -- freeze-owner。冻结阻止后续登录、领取和敏感步骤。当前只支持冻结，无自助解冻流程。已经为上游接受的动作须在上游独立核实。

## 备份、恢复和回退

- 生产动作关闭。合成磁盘动作只在测试程序注册。
- SQLite 迁移在启动时于专用库中事务执行。使用专用卷加密及独立加密备份存储。上线前保留旧镜像与迁移前备份。旧程序会拒绝未知 schema。回退前停掉单实例并离线核对版本兼容性。
- 使用 npm run admin -- backup /secure-backups/new.sqlite 生成 SQLite 在线快照。目标必须是新文件。按组织策略移至独立受限存储。
- 配置新 DB_PATH 并复用源库的 origin、tenant、环境与 Key ARN，在隔离网络执行 npm run admin -- restore /secure-backups/selected.sqlite。核对最新停用、撤销和验证器状态后再开放入口。恢复清除旧会话和引导窗口，未执行任务失效，在途任务转 UNKNOWN，快照里的活动凭据一律停用。用新的凭据记录恢复业务前应先核对上游状态。禁止自动重放。此流程不包含 SQLite 快照回退专项。
- 对上游令牌先在上游撤销，再在界面记录。删除会丢弃数据库活动版本的密文。历史备份和数据库介质按保留策略处理。

参考 [SQLite 在线备份](https://www.sqlite.org/backup.html) 和 [WebAuthn](https://www.w3.org/TR/webauthn-3/)。

## P04 可选集成

独立运行保持默认。集成只用明确批准的一组 Core 和 Secrets 所有者、MCP 客户端、精确资源及目标配置。按 [Core 对接样例](../deploy/core-integration.example.json) 设置 SECRETS_MODE=integrated 与 CORE_CONFIG。为双方准备专用 mTLS 证书，并经独立渠道核对叶证书 SHA-256 值。两侧内部监听仅允许对应服务访问。把回调只路由到该部署编号的单个 Core 实例。多实例需分别使用部署编号并做精确路由，相关部署未验收。

首次打开集成审批时，先登录 Secrets，再选择“验证 OpenRemote 账号”。在原 Core 域名确认后返回同一审批单，用 Secrets 通行密钥批准。浏览器的 Core 验证失效时须重新确认身份。原执行引用到期、撤销或被重启丢失后重新发起。代理及监控必须省略认证回调的查询参数和内部正文。参见 [内部契约](../contracts/core-v1.md)。

## P05/P06 动作

在专用 QA 路径准备 [目标文件](../deploy/targets.example.json)，设置 TARGETS_FILE，并仅启用所需的 SSH_DIRECT 或 RUNNER_ASSIGN。两项默认关闭。目标地址、认证账户、指纹、项目、Runner、保护范围和标签须通过独立管理渠道确认。修改目标策略会使旧绑定失效。变更时使用新的目标引用，重新登记和审批。

- S1 使用固定数值地址和 SSH 主机指纹，以及目标侧受限的只读账号。只允许查询根文件系统。私钥支持未加密 OpenSSH 格式和可转换的 RSA/EC PKCS#8 PEM。旧库中的 Ed25519 PKCS#8 记录需先替换成未加密 OpenSSH 版本。使用出口限制和目标侧 ForceCommand 等账号策略。参考 [SSH 主机身份](https://www.rfc-editor.org/rfc/rfc4251#section-4.1)。
- R1 使用明确授权的专用调用身份。限制在可信命名空间内的两个私有项目及获准的、未锁定的受保护项目 Runner。授予查项目、查 Runner 和向指定项目分配所需的最小角色或细粒度权限。上游写入前后均查项目关系。回执不明时用页面“核对上游关系”只读观察。关系仍缺失时由上游管理员核对。参考 [GitLab Runners API](https://docs.gitlab.com/api/runners/#assign-a-runner-to-project)和 [细粒度权限](https://docs.gitlab.com/auth/tokens/fine_grained_access_tokens_rest/)。
- SSH_RELAY 和 RUNNER_PROVISION 即使配置为启用也保持关闭，服务发出固定告警码。S2 仍需经批准的设备路径与 SSH-02 绑定验证，R2 仍需独立管理身份、隔离证据和安全注册交付渠道。
