# 独立 API 错误

响应为 code、correlationId、retryable 和可选 retryAfter。不存在与不可见对象使用同一错误。查询不会批准、领取或重放外部动作。完整定义见 [OpenAPI](openapi.json)。

| HTTP | code | 调用方处理 |
|---|---|---|
| 400 | INVALID_INPUT | 修正输入、媒体类型或大小。 |
| 401 | AUTH_REQUIRED | 打开同一站点并重新登录。 |
| 403 | FORBIDDEN | 当前来源、验证证明或配置未授权此操作。 |
| 404 | NOT_FOUND | 核对请求号和可用身份。 |
| 409 | STATE_CONFLICT | 刷新记录。核对旧版本、幂等键以及目标是否已有任务。 |
| 410 | AUTHORIZATION_EXPIRED | 查看详情与原因。新任务需要重新发起和批准。 |
| 429 | RATE_LIMIT | 等待 Retry-After。 |
| 503 | DEPENDENCY_UNAVAILABLE | 检查健康和原任务状态。结果不明的动作只能对账。 |

MCP 适配器属于 P04。当前部署使用同源浏览器 API。
