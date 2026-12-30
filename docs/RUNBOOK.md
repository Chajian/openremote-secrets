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
