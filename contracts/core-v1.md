# Core ↔ Secrets 内部 HTTP 契约 ors.v1

凭据路径使用私网 HTTPS 双向 TLS，校验证书链、服务端名称及对端叶证书 SHA-256 固定值。两侧各用独立监听。内部 POST 请求体携带 version，值为 ors.v1。浏览器只访问公开入口。

| 接收方 | 内部路径 | JSON 请求字段（除 version） | 成功响应 |
|---|---|---|---|
| Secrets | POST /internal/v1/actions | binding、可选 actionId | actions 数组，最多 20 条。每项含 actionId、targetRef、alias、params |
| Secrets | POST /internal/v1/requests | binding、authRef、expiresAt、requestKey、actionId、targetRef、params | 202，requestId、digest、state、expiresAt。Core 校验回执后绑定原授权 |
| Secrets | POST /internal/v1/requests/query | binding、authRef、requestId、digest | requestId、state、reasonCode、expiresAt。执行结果留在手机页面 |
| Core | POST /internal/v1/credentials/check | binding、authRef、requestId、digest | expiresAt，核对原设备、访问令牌行、授权授予、资源及任务 |
| Core | POST /internal/v1/secrets/exchange | state、code、verifier | ownerId、issuer、webRef、expiresAt。code 一次性，最长 60 秒 |
| Core | POST /internal/v1/credentials/web/check | ownerId、webRef | expiresAt，核对原 Core 网页会话 |

binding 固定包含 deployment、ownerId、clientId、resource、deviceId。ownerId、targetRef、requestId、requestKey 和非空 deviceId 使用 UUID。resource 为配置中完整 HTTPS MCP 资源 URI。Core 只在自有库中保存对原访问令牌行的短时引用。expiresAt 为 Unix 毫秒。digest 是 Secrets 生成的 64 位小写十六进制任务摘要。

支持 ssh.disk.v1 和 gitlab.runner.assign.v1。磁盘请求的 params 仅有 volumeRef 字段，值为 root。分配请求使用空 params 对象。S2 和 R2 保持关闭。

同绑定同键同摘要复取同一对象。改变摘要或原引用返回 409。Core 回执未绑定、依赖暂不可达或请求落到其他部署监听时返回 503，保持原状态和期限。原 Core 实例明确丢失原引用返回 410，尚未领取的本人记录保持可查并转 EXPIRED。跨账号、客户端、资源、设备或未知对象返回 404。已领取且外部状态不明时进入 UNKNOWN，禁止重发。

浏览器验证使用固定回调 /integrations/core/callback。state 和 PKCE verifier 为 32 字节随机值的 base64url；挑战为 verifier 的 SHA-256 base64url。确认页要求已登录的 Core 会话和精确受信 origin，POST 另验 CSRF。Secrets 核对明确配置的 Core 主体及本地所有者，管理权限继续由 Secrets 自己的验证器与本地会话控制。
