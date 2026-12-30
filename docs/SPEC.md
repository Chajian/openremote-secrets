# OpenRemote Secrets 产品与技术规格书

**SPEC v0.10.0 · 2026-12-30 · 设计评审稿**

OpenRemote Secrets 是面向自托管场景的独立凭据服务设计。基础产品使用浏览器操作。OpenRemote 是可选集成，参考基线为 [OpenRemote Desktop @ a8cef23](https://github.com/Chajian/openremotedesktop/commit/a8cef23ee41a57562fe17bad94277327384ea068)。与同版实施计划一起阅读。当前仓库只含设计，尚无服务程序、部署镜像或经过验证的运行参数。

## 1. 决策摘要

**先验证独立运行，再验证集成。** 即使没有安装过 OpenRemote，服务也应能通过自己的 HTTPS 入口初始化、登录、管理凭据、提交任务、批准和查结果。直接访问的目标仍需合法网络路径与上游权限。集成用户仍只连接一次原 MCP。只有临时设备中转依赖已配对的 OpenRemote 设备。

本版已合入 SSH-02（先绑定公钥再批准）和 UX-03（重启后的审批体验）。未增加数据库回退专项或新的外部撤销存储。所有安全保证均是验收目标，生产注册和中转默认关闭。

| 决策 | 首版约束 | 依据与代价 |
|---|---|---|
| D0 独立运行 | 默认 standalone。自有身份、管理端、业务 API、存储与任务执行，不导入 Core 运行时 | 仅启用集成时打开 OpenRemote 适配器。详见 §4.1 和 §8.1 |
| D1 一个入口 | 集成时复用原域名、`/mcp`、原 OAuth 及工具。额外三个服务端工具，不新增 Secrets MCP | [工具注册](https://github.com/Chajian/openremotedesktop/blob/a8cef23ee41a57562fe17bad94277327384ea068/apps/server/src/mcp/mcp-handler.ts#L29-L46)已有实现。部分 [ChatGPT 工作区](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt) 需管理员刷新和批准新工具 |
| D2 零 Agent 升级 | 不改安装器、设备配对、DC 包、工具清单哈希、WSS 协议版本和 Agent。不得静默下载执行插件 | [0.1.6](https://github.com/Chajian/openremotedesktop/blob/308a644428af752658a4f1cc7bd75ed03613d901/apps/agent/src/relay/relay-client.ts#L406-L419) 和 [0.1.7](https://github.com/Chajian/openremotedesktop/blob/a8cef23ee41a57562fe17bad94277327384ea068/apps/agent/src/relay/relay-client.ts#L406-L419) 均使用协议 1。旧设备没有新增安全存储或可信执行能力 |
| D3 独立服务 | 独立仓库、域名、镜像、数据库、KMS 身份、资源预算、CI/CD 与回滚。保留 Core 内小型适配层 | 普通路径没有 Secrets 依赖。只有凭据业务存在受限双向 API 依赖。参见 [资源隔离](https://learn.microsoft.com/en-us/azure/architecture/patterns/bulkhead) |
| D4 云端方案 A | 用户手机浏览器直接向 Secrets 录入，云端密文存储，授权后的受信服务短时解密 | [AWS 信封加密](https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/how-it-works.html) 能降低单独泄露数据库的风险。应用及其 KMS 身份同时失陷仍有明文风险 |
| D5 路径优先级 | 内网直达或企业堡垒机优先。设备 W 临时中转单独验证。Runner 先区分已有分配与新建注册 | [OpenSSH](https://man.openbsd.org/ssh_config#ProxyJump) 与 [GitLab 分配 API](https://docs.gitlab.com/api/runners/#assign-a-runner-to-project) 均可利用既有基础设施。没有经批准的网络路径时拒绝执行 |
| D6 失败隔离 | Secrets 或 KMS 不可用时只拒绝依赖它们的新任务。旧远控及独立运行的 Runner 不以 Secrets 为启动条件 | [原健康检查](https://github.com/Chajian/openremotedesktop/blob/a8cef23ee41a57562fe17bad94277327384ea068/apps/server/src/health/routes.ts#L4-L18) 与 [原部署](https://github.com/Chajian/openremotedesktop/blob/a8cef23ee41a57562fe17bad94277327384ea068/docker-compose.yml#L1-L48) 都不得新增远端探活。必须通过故障测试才能做承诺 |

**明确不做。** 首版不提供通用明文读取、任意 URL 代理、任意 SSH Shell、自动从聊天提取密钥、默认授权长期任务、按聊天窗口识别权限、任意脚本注入或向其他账号共享。没有强制 Docker Desktop、Sandbox、浏览器插件、新 App、新后台守护进程。通用 HTTPS 模板作为后续扩展，不阻塞两个重点场景。

## 2. 测试场景与保护目标

使用虚构目标和合成凭据。W 表示候选中转设备，M 表示候选构建机。下表是测试输入，不代表实际生产部署。

| 编号 | 测试前提 | 不得由此推断 |
|---|---|---|
| E1 兼容性 | 覆盖 Agent 0.1.6 和 0.1.7、旧工具和已配对设备 | 已完成各平台回归或 Core 发版时绝不断线 |
| E2 中转候选 W | Windows 系统已有 OpenSSH 客户端及临时身份生成能力 | 设备可信、网络允许中转、主机指纹正确或真实登录成功 |
| E3 构建候选 M | 具备 SSH 管理入口的 macOS 测试机，支持独立构建身份 | 已配置 GUI 会话、可访问 GitLab、具备新建权限或进程与 Runner 一一对应 |
| E4 同账号反例 | 远控、构建和配置文件所有者相同，远控身份能够访问本机配置 | 文件权限收紧至仅所有者可读即可隔离同一 OS 账号 |

**保护强度要分级。** L1 保护凭据传输，原文不作为标准 MCP 参数、结果、原有 Core 日志或操作缓存的内容。L2 增加服务端授权、最小作用域、目标核验与撤销。L3 要求普通 Agent 和不受信构建脚本无法读取、替换或调用持有长期身份的执行环境。首版所有新增路径要求 L1、L2。新 Runner 自动注册还必须通过 L3。符合 E4 的目标不能直接上线该功能。已有受控资产不在此次变更中迁移。

[项目安全模型](https://github.com/Chajian/openremotedesktop/blob/a8cef23ee41a57562fe17bad94277327384ea068/docs/security.md#L7-L20)说明旧 Core 看得到普通工具载荷。[Agent 操作缓存](https://github.com/Chajian/openremotedesktop/blob/a8cef23ee41a57562fe17bad94277327384ea068/apps/agent/src/requests/operation-store.ts#L85-L89)的默认保留窗口为 15 分钟，[结果可回查](https://github.com/Chajian/openremotedesktop/blob/a8cef23ee41a57562fe17bad94277327384ea068/apps/agent/src/requests/operation-store.ts#L140-L170)。关闭日志、命令遮罩、改用普通交互式 stdin 不能形成隔离。普通远控原有的文件和进程权限仍在，系统无法阻止用户自行把秘密粘进对话，也不能阻止已有等价权限的其他工具绕开本产品流程。[同机隔离依据](https://github.com/Chajian/openremotedesktop/blob/a8cef23ee41a57562fe17bad94277327384ea068/docs/security.md#L75-L85)

## 3. 用户旅程与验收要求

### 3.1 手机管理

- **F01 进入。** 独立用户从固定 HTTPS 域名登录，登记通行密钥及备用验证方式。启用集成后可增加「使用 OpenRemote 登录」，在 Core 侧只显示静态链接。复用既有登录，不改变远控账号、设备配对和原 OAuth 受众。
- **F02 管理。** 手机提供「我的凭据」「待授权」「使用记录」。支持新增、版本替换、限用、暂停、删除和撤销。SSH 私钥可从可信本地文件导入，Token 可在安全页粘贴。私钥若仅在离线电脑上则等待该来源可用。SSH 首版只接受经库验证的支持格式，不支持的格式或口令策略须明确拒绝。禁止要求用户去 Chat 转换。
- **F03 最少展示。** 保存后显示用户自定别名、公开指纹或随机版本号、允许目标、状态和最近使用时间。原文不回显、不导出、不进入剪贴板历史功能、URL、浏览器持久存储、第三方统计与错误回放。服务端无法保证手机系统剪贴板、输入法或受控终端的安全。
- **F04 一次批准。** 页面从服务端取真实操作摘要，展示账号、发起客户端、目标、经由设备、动作、权限、期限、不可逆影响。通过 WebAuthn 验证用户在场且完成本地验证。允许一次、拒绝或取消。更改设备、目标、命令模板或凭据版本必须重新申请。高风险共享 Runner 另显影响范围。
- **F05 恢复。** 手机丢失优先用备用通行密钥。恢复时撤销原管理会话，冻结待办、停用遗失验证器并记录通知。首版未完成可信恢复流程时，允许冻结，不允许仅凭 Chat 或普通登录重置并恢复使用。退出和撤销语义须在 UI 分开。

依据为 [WebAuthn](https://www.w3.org/TR/webauthn-3/)、[OWASP 交易授权](https://cheatsheetseries.owasp.org/cheatsheets/Transaction_Authorization_Cheat_Sheet.html) 和 [MCP 敏感输入规则](https://modelcontextprotocol.io/specification/2025-11-25/client/elicitation)。

### 3.2 从网页或聊天到完成

| 用户意图 | 手机确认内容 | 可返回的安全摘要 |
|---|---|---|
| 查询指定主机磁盘 | 显示实际路径、可选设备、主机指纹、低权限账号和只读磁盘查询。未经批准不更换路径 | 目标别名、容量、已用、剩余、百分比、采集时间 |
| 给项目接入已有 Runner | 说明源项目、目标项目、Runner ID、执行器、保护范围、标签与共享影响 | 关联结果、项目 ID、Runner ID、在线状态 |
| 在目标 Mac 新建独立 Runner | 显示 GitLab 实例、项目、执行账号、机器指纹、执行器、标签、持久保存提醒与隔离检查 | 已创建、已注册、在线、待核实等分阶段状态，绝不回传注册响应正文 |

**F06 操作入口。** 手机网页选择已配置的目标和动作，由服务器生成不可变的申请。用户检查摘要后用通行密钥批准或拒绝，关闭网页不触发批准。放行后可在原页面查看进度和允许的结果字段。全程无需 MCP 客户端。

**集成模式。** Chat 通过原连接选择已允许动作，提交申请后立即得到编号和待办入口，用户可在手机批准。支持 URL 交互时用浏览器打开，其他客户端用普通链接或直接打开待办。用户从已登录的网页查看完成结果或让 Chat 主动查状态。不依赖客户端推送、后台持续运行对话或模型始终在线。审批链接仅定位对象，GET 不改变状态。缺少会话、错误账号或仅持有链接不能批准、领用或读取原文。

**F07 不可用体验。** Core 未启用集成时不注册凭据工具。配置开启而服务宕机时工具表稳定，仅凭据工具报告暂不可用。既有聊天授权不授予任何解密权。升级后仅第三方缓存可能需刷新工具目录。普通 MCP 认证失败才走原有认证响应，Secrets 故障不得触发全局重新登录。

## 4. 服务、信任与调用边界

### 4.1 部署模式与兼容性

| 能力 | standalone（默认） | integrated（可选） |
|---|---|---|
| 启动与身份 | 仅 Secrets、自有 HTTPS 入口、持久卷和 KMS。内建本地通行密钥账户 | 保留本地账户，按配置增加 OpenRemote 身份和内部服务间调用 |
| 手机与任务 | 本地用户能录入、轮换、停用、申请、批准、执行、查询及查看审计 | OpenRemote 用户用原账号进入其独立主体空间，支持 MCP 申请 |
| S1 / R1 / R2 | 在目标可达、动作已启用且满足隔离前提时可用。目标从本地目标注册表选择 | 相同前提。来源为 Core 的任务额外核验原授权 |
| S2 旧设备中转 | 不展示动作，拒绝设备参数。无 WSS、Agent 或 Core 的依赖 | 默认关闭，须通过 SSH-02 专项验收 |
| 故障边界 | 不查询 Core 域名，不加载其客户端或要求服务证书 | Core 故障只阻止依赖其身份或设备的任务。Secrets 故障不改变普通远控路径 |

模式按服务配置确定，客户端不得声明或切换。服务内以稳定的 issuer、subject 和租户映射到随机内部 ownerId。每条任务固化来源、入口、授权类型和主体。不同来源同名、同邮箱不能合并。切换模式不迁移资产、授权或会话。禁用集成后冻结依赖它的待办，已执行但结果不明者保留对账义务。不得在 Core 不可达时把原任务降级为本地身份。重新开启集成不自动继承旧许可。

### 4.2 模块职责

| 执行方 | 职责 | 禁止 |
|---|---|---|
| OpenRemote Core（可选） | 现有 OAuth、网页账号、设备所有权、3 个静态工具、轻量身份核验、可选的本地固定模板调度 | 持有解密角色、保存业务密钥、读取 Secrets 库、启动探活依赖、给 Secrets 暴露任意命令接口 |
| Secrets | 本地账号、独立手机站、策略、版本、审批、执行、结果白名单、审计、过期和对账 | 获取原 MCP Bearer 或设备刷新令牌、直读 Core 库、为任意目标代理任意请求 |
| 云端 KMS | 独立环境的密钥管理、受控数据密钥操作 | 把长期访问密钥下发到用户设备或 Core |
| 旧 Agent / DC | 仅在选用 W 中转时通过原工具启动经审核的系统能力，返回非敏感结果 | 接收业务私钥、Runner Token、可直接领用的 URL 或任意第三方动态插件 |
| 目标系统 | SSH 主机验证及命令权限、GitLab 创建与分配授权、Runner 本地运行 | 把文件权限当作不同用户之间已经实现的隔离证据 |

**受信假设。** 独立模式由 Secrets 验证本地账户，集成路径额外信任 Core 鉴别其账号和设备，信任 Secrets 服务及其受限运行身份。使用 W 时也信任该机与原设备会话。恶意管理员、被控制的终端、被替换的网页、已失陷的应用和运行身份组合均超出单纯在途加密的保证。原 Agent 可运行 Shell，不能证明中转公钥来自未被篡改的程序。

**集成路径的调用约束。** 旧请求只走 Core、原库和原 WSS。凭据请求为 Core 调用 Secrets。手机登录与执行前校验允许 Secrets 请求 Core 的受限内部端点，二者不能互相嵌套等待。提交接口先持久化返回，执行在 Secrets 自己的队列进行。Core 未收到响应或未完成 authRef 关联时一律不得执行。相同请求键仅允许复取原任务绑定，不延长权限。核验端点只查本地状态，不调用 Secrets。服务间双向 TLS、独立服务身份与路径权限、入口限流。证书过期时仅扩展拒绝访问。禁止通过转发普通用户头冒充服务。

**部署边界。** 建议单独仓库 `openremote-secrets`。一个模块化服务提供手机页、内部 API、执行和调度，首版专属单实例 SQLite 队列。独立构建、镜像摘要、网络、日志、计算、卷和备份。可选 SSH 入口必须独立受限，不能取得 KMS 权限。Core 内只保留契约适配层。若共用宿主机，不承诺能承受其磁盘、内存和系统故障。

## 5. 身份、授权与接口契约

### 5.1 身份连续性

**独立身份。** 首版支持单个本地所有者。通过受保护的服务器管理终端显式发起一次性初始化，短码仅显示一次，最多 10 分钟，在专用 HTTPS 页面提交，禁止置入命令参数、URL、普通日志或聊天。服务仅保存短码验证材料，限制尝试次数。校验通过后登记通行密钥，原子创建所有者并永久关闭首次注册。并发仅允许一次。不得以“数据库为空”作为自动重新开放注册的依据。建议登记第二枚通行密钥，遗失全部验证器时冻结并按受控恢复策略处理，禁止默认密码和匿名抢注。

本地登录和批准使用不同的一次性 WebAuthn 挑战。校验受信 origin、RP ID、签名、凭证归属及用户验证。使用独立的 Secure、HttpOnly、SameSite 会话，验 Origin 和 CSRF，建议空闲 15 分钟、绝对期限 8 小时。账户、会话、策略、凭据版本和目标在执行前本地复核。退出或失效阻止下一敏感步骤。登录不自动授予解密权限。参考 [WebAuthn](https://www.w3.org/TR/webauthn-3/) 和 [OWASP 身份认证](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)。

**集成身份。** 以下六项只适用于 OpenRemote 来源。网页直接发起的集成任务核验 webRef。MCP 任务额外要求原 authRef。所有入口共用任务摘要、策略与版本校验。

1. **MCP 调用。** 复用 [原验证器](https://github.com/Chajian/openremotedesktop/blob/a8cef23ee41a57562fe17bad94277327384ea068/apps/server/src/mcp/auth-verifier.ts#L10-L35)，保留原资源、scope 和客户端授权校验。Core 从已验证上下文取得 ownerId、clientId、精确 resource 和受信部署 ID。禁止模型提交这些身份。不同 Core 实例的同名用户不可互认。不得将原 OAuth Token 交给 Secrets。[MCP 安全要求](https://modelcontextprotocol.io/specification/2025-11-25/basic/security_best_practices)
2. **授权引用。** 建议在 Core 内给任务分配不可猜的短期 authRef，绑定原访问令牌的内部行 ID、用户、客户端、资源、设备及请求摘要。只在受限内存表中保留映射，不保存原 Token。当前 [令牌行 ID](https://github.com/Chajian/openremotedesktop/blob/a8cef23ee41a57562fe17bad94277327384ea068/apps/server/src/oauth/token-repository.ts#L78-L106) 独立生成，但现有验证器未导出，须新增内部查询。创建时绑定规范化申请和唯一任务。S2 在准备回执核验完成后仅允许一次附加临时公钥和连接代次。Core 与 Secrets 都要确认最终摘要一致后才接受批准。不得以首次收到的任意回调覆盖原申请。限制条数，过期删除，确认重启丢失后按 §6.3 终止旧授权，不删除审批单，不能按用户与客户端名重建。仅凭引用不能发起操作。
3. **网页登录。** Secrets 通过预登记的固定客户端复用 Core 登录。新增隔离的网页授权码入口和后端兑换，使用成熟实现、精确 HTTPS 回调、一次性短码、state、PKCE S256、发行方校验和防重放。禁止共享 Cookie、放宽旧 `mcp` scope 或把旧 OAuth 当成现有 OIDC。Secrets 后端获取受信用户与短期网页会话引用，独立本域 Secure、HttpOnly、SameSite Cookie。写操作验 CSRF、Origin 和会话。建议空闲 15 分钟、最长 8 小时，关键写操作再次验证。Core 原会话失效则禁止后续敏感使用。[原会话](https://github.com/Chajian/openremotedesktop/blob/a8cef23ee41a57562fe17bad94277327384ea068/apps/server/src/auth/session-repository.ts#L63-L108) · [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700)
4. **复核。** 批准和执行前逐次检查原始授权引用、有效期、撤销、resource、客户端授权、用户、手机端会话引用、设备归属、版本及目标。若行动尚未执行，原始访问令牌到期即要求重新发起，刷新不能自动复活旧授权。过期上限以最早者为准。建议将任务最大剩余时间告知用户。按 [设备仓库](https://github.com/Chajian/openremotedesktop/blob/a8cef23ee41a57562fe17bad94277327384ea068/apps/server/src/devices/device-repository.ts#L85-L98) 排除已删除、已撤销、错用户设备，再排除 [临时支持身份](https://github.com/Chajian/openremotedesktop/blob/a8cef23ee41a57562fe17bad94277327384ea068/apps/server/src/dashboard/routes.ts#L124-L135)，无法确认正式身份时拒绝。经由 W 的任务额外要求当前 READY。
5. **任务绑定。** 由 Secrets 生成不可变、版本化摘要，覆盖部署、owner、client、动作、凭据 ID 和版本、目标、主机身份、经由设备、S2 连接代次及临时公钥指纹、项目、执行器、模板与参数、权限、次数、有效期及策略版本。限制参数类型和长度，规范化后同一份结构用于展示和执行。随机 WebAuthn 挑战与摘要一一绑定，验证 origin、RP ID、用户验证标志、凭证归属和挑战有效性。修改任何敏感字段都须重新批准。
6. **可见性。** 同一 owner、client 和 resource 的不同聊天通常不能可靠区分。状态按用户、客户端和受众校验，持有请求 ID 仍不足以查询。高敏结果仅在手机上展示。执行必须来自原授权，完成摘要仅允许在原 authRef 失效前且发起令牌仍有效时查看。客户端撤销后隐藏旧结果，再授权不自动恢复。其他情况只允许本人在手机端查看。[原操作策略](https://github.com/Chajian/openremotedesktop/blob/a8cef23ee41a57562fe17bad94277327384ea068/apps/server/src/operations/access-policy.ts#L15-L25)

### 5.2 MCP 对外契约（仅集成）

只在本地功能开关开启时并列注册以下工具。静态 JSON Schema，拒绝未知字段、自由脚本、目标 URL、原始请求头、Token 和私钥字段。ID 使用由系统产生的不透明标识。动作过滤仅允许枚举。客户端请求键限 UUID。服务端返回不包含原始异常。

| 工具 | 输入 | 输出 |
|---|---|---|
| `odr_list_secret_actions` | 可选 deviceId、动作类别、cursor | 当前主体可申请的 actionId、脱敏名称、targetRef、必要前提、是否需批准。默认不列举整个凭据库 |
| `odr_request_secret_use` | 创建时 actionId、targetRef、可选 deviceId、限定参数对象、requestKey。S2 使用 phase=prepare 或 resume 时只传原 requestId 和步骤幂等键，禁止替换参数或提交公钥 | 返回 requestId、state、expiresAt 和下一步。准备不接触业务密钥，只有完成最终批准后才能 resume |
| `odr_get_secret_operation` | requestId | state、stage、reasonCode、retryAfter、白名单结果。只读，绝不隐式执行或重放 |

示例为磁盘查询，两个对象分别代表提交与返回。各 ID 为演示值。凭据从服务器上已绑定的动作策略解析。

```json
{
  "actionId": "ssh.disk.v1",
  "targetRef": "target_demo_7",
  "params": {"volumeRef": "volume_root"},
  "requestKey": "cc07486a-6942-41e3-9404-0423802da60c"
}
```

```json
{
  "requestId": "req_demo_8",
  "state": "PENDING",
  "expiresAt": "2026-12-30T10:10:00Z",
  "approvalUrl": "https://secrets.example.invalid/requests/req_demo_8"
}
```

**动作白名单。** `ssh.disk.v1` 只接受预设 volumeRef。 `gitlab.runner.assign.v1` 只接受已登记项目与 Runner 引用。`gitlab.runner.provision.v1` 只接受项目、设备、执行器模板、标签集合的引用。每种动作定义参数、展示、最大权限、执行、结果过滤、失败对账。相同协议扩展优先复用模板。可执行身份、目标和脚本不能由模型覆盖。

### 5.3 内部 HTTP 与手机 API

下列为拟新增契约。使用 JSON 和 HTTPS，除网页跳转外，内部接口均要求服务级认证，网络层阻止公网直接访问。不得把可信内部身份字段直接从外部请求复制。手机站可使用独立域名。 独立模式不注册 Core 集成端点。网页业务 API 两种模式共享，以已验证会话决定来源。来自浏览器的调用不能覆盖身份字段。

| 调用方向 | 路径与方法 | 校验与结果 |
|---|---|---|
| 手机 → Secrets | POST `/v1/setup`，POST `/v1/auth/{begin,finish,logout}` | 本地初始化、挑战与验证、退出。setup 仅在显式开启的首个登记窗口可用，校验初始化材料与通行密钥注册证明 |
| 手机 → Secrets | GET/POST `/v1/targets`，GET `/v1/actions` | 本地目标登记需二次验证与出口策略核验。返回可见目标引用及允许动作，禁任意地址代理 |
| 手机 → Secrets | POST `/v1/requests`，GET `/v1/requests` | 从当前主体选择 actionId、targetRef、受限 params 和 requestKey。202 返回持久化申请，列表仅本人可见。独立模式禁用 S2 |
| Core → Secrets | GET `/internal/v1/actions` | 从认证上下文派生主体，返回可申请动作分页，默认每页 20 条 |
| Core → Secrets | POST `/internal/v1/requests` | 主体、authRef、请求键、动作及已规范化参数。202 返回申请。相同键重试先查原记录 |
| Core → Secrets | GET `/internal/v1/requests/{id}` | 核验原主体和授权，返回摘要。跨用户、跨客户端和不存在统一 404 |
| Core → Secrets | POST `/internal/v1/requests/{id}/relay-proof` | 可选中转试验才开放。仅接收绑定本次挑战的公钥、原操作关联和设备证明，在最终批准前固化绑定，不接受模型提供的密钥或任意动作 |
| Secrets → Core | POST `/internal/v1/credentials/check` | 限本部署 authRef 或 webRef、受众、摘要及设备。返回准许与截止时间或拒绝。禁止任意用户枚举和命令提交 |
| 浏览器及 Secrets → Core | GET `/integrations/secrets/authorize`，POST `/internal/v1/secrets/exchange` | 登录和明确同意后签发短码，仅注册的 Secrets 可兑换。状态改变使用防 CSRF 的确认 POST，GET 不批准 |
| 手机 → Secrets | GET/POST `/v1/secrets`，POST `/v1/secrets/{id}/versions` | GET 仅元数据。写入前二次验证，原文仅走加密请求体。版本替换使用预期当前版本防并发覆盖 |
| 手机 → Secrets | POST `/v1/secrets/{id}/disable`、`/revoke`，DELETE `/v1/secrets/{id}` | 停发并取消未执行任务，区分云端停用、上游撤销、备份到期 |
| 手机 → Secrets | GET `/v1/requests/{id}`，POST 同路径下 `/allow-preparation`（仅 S2）、`/challenge`、`/approve`、`/deny`、`/cancel` | 手机与原主体一致，原子消费挑战。拒绝重复或过期批准。WebAuthn 登记和恢复单独路由，禁止 Chat 调用 |
| 手机 → Secrets | GET `/v1/audit` | 仅本人授权范围的时间、动作、目标别名和结果码，不展示原始请求、输出或敏感 URL |

**HTTP 约定。** 400 参数错误，401 当前身份失效，403 权限不足，404 隐藏不可见对象，409 幂等冲突或状态变更，410 已过期，429 限流，503 依赖不可用。错误体仅 code、correlationId、retryable、可选 retryAfter。仅原 MCP 自身认证失败可透出原 401。内部身份失败和依赖错误在 MCP 侧均映射为单工具 `isError: true`。[MCP 错误语义](https://modelcontextprotocol.io/specification/2025-11-25/server/tools)

## 6. 生命周期、一致性与数据

### 6.1 状态与并发

| 状态 | 允许的后续状态 | 约束 |
|---|---|---|
| PREPARING | PENDING / DENIED / CANCELLED / EXPIRED / FAILED | 仅 S2，准备许可与最终批准独立，先固化公钥与任务，准备失败不申请执行 |
| PENDING | APPROVED / DENIED / CANCELLED / EXPIRED | S2 缺少绑定不得进入此状态。含准备时间在内默认 10 分钟，不超过原授权期限 |
| APPROVED | CLAIMED / CANCELLED / EXPIRED / FAILED | 默认 60 秒领取一次，仅 S2 需显式 resume，其他动作由受控队列领取。S2 仅可续接已经批准的同一把临时公钥及连接代次 |
| CLAIMED | RUNNING / FAILED / CANCELLED / UNKNOWN | 数据库条件更新和唯一租约，执行前复核。崩溃后有副作用证据不明则 UNKNOWN |
| RUNNING | SUCCEEDED / FAILED / CANCEL_REQUESTED / UNKNOWN | 逐阶段写入意图与已确认外部 ID。禁止进入自动重发队列 |
| CANCEL_REQUESTED | CANCELLED / SUCCEEDED / UNKNOWN | 仅确认未发生或已成功中止时记取消，外部已完成则记录真实结果 |
| UNKNOWN | SUCCEEDED / FAILED / CANCELLED | 只允许经对账和有据可查的人工裁决转移。部分完成保留阶段与补偿状态 |
| 其他终态 | 无 | 不复活。新任务重新审批 |

状态与审计在同一事务落库。请求幂等主键为部署、来源、owner、client、resource、动作阶段、requestKey（本地网页使用固定且非空的站内客户端和受众）。相同键且摘要相同返回同一任务，不同摘要报冲突。并发同一目标与动作再加互斥，避免模型生成新键导致重复创建。领取后不得回退到 APPROVED。领取只能防止两个工作者同时执行，不能保证外部系统恰好执行一次。审批超时不等于关闭已建立的连接。

**撤销竞态。** 解密前及每个外部写操作前检查当前策略、授权引用、版本、目标和任务状态。拒绝后不再发起新动作。检查与外部提交之间仍有竞态，记录最后检查时间和外部回执。已接受的写入需单独补偿。服务不可达时允许通过独立上游管理员入口止损。不得宣称离线服务可以即时吊销已经交付的 Token。

### 6.2 数据最小集

| 专属数据 | 关键字段和约束 |
|---|---|
| secrets / secret_versions | tenant、owner、secretId、kind、alias、currentVersion、status。版本唯一，密文包、keyArn、createdAt、状态。禁止明文字段和 Token 可逆提示 |
| targets / policies | 受信目标、主机公钥或 CA、批准路径、端口、账户、模板、项目与设备关联、允许的客户端、动作、版本、有效期。默认拒绝 |
| requests / approvals | 不可变摘要、规范化非敏感参数、状态、引用、挑战、截止时间、已验证验证器 ID、授权与取消记录 |
| attempts / external_refs | 阶段、租约、写入意图、外部 Runner 或管理器 ID、回执状态和补偿状态。不得存上游原始响应 |
| authenticators / sessions | WebAuthn 公钥、归属、状态、短会话验证材料、会话上限。无手机私钥 |
| audit / sanitized_results | 事件流水、主体、动作、目标引用、时间、结果码。拟定结果 15 分钟、去重和对账记录至少 30 天、审计 90 天。未对账记录禁止按普通 TTL 自动删除 |

仅保存必要元数据，跨服务不建数据库外键。首版单节点 SQLite 使用独立磁盘与事务，队列采用有限并发。审计写入失败时拒绝新敏感动作，保留应急冻结能力。审计导出到独立受限存储。删除先置墓碑并阻止使用，再按备份保留期清理。发生恢复或删除冲突时以拒绝使用为先。

### 6.3 UX-03 · 重启与审批状态

审批单、归属、终态和必要安全摘要在 Secrets 独立持久化。Core 的 authRef 仅用于复核原执行授权。手机端查看本人历史只依赖当前有效的对应身份和查看权限，不要求旧 authRef。新登录不得使原授权复活。独立模式没有 authRef，Core 的重启不得改变本地任务。

| 情况 | 状态与界面 | 允许动作 |
|---|---|---|
| 未登录或手机会话失效 | 登录后返回原待办，身份核验前不展示详情 | 重新登录，不能自动批准 |
| Core 暂不可达 | 显示“暂时无法核验，请稍后刷新”。必要时仅显示通用提示，检查接口返回 503 | 不判永久失效，不重复提交，不延长有效期 |
| Core 已恢复，明确告知原 authRef 丢失，且尚未领取（含 PREPARING） | 后台复核将旧单置 EXPIRED，本人 GET 返回 200，原因 AUTH_CONTEXT_LOST。显示“原授权已失效，业务动作尚未执行” | 旧单批准返回 410。新申请使用新编号和请求键，重新确认，不能继承旧审批 |
| 已领取且执行证据不明 | 显示“执行结果待核实”，进入 UNKNOWN | 仅对账。不得直接重试或创建第二个 Runner |
| 已完成 | 保留终态。本人经有效网页身份验证可看安全摘要 | 不恢复旧 MCP 查询权或执行权 |
| 对象不存在或无权查看 | 统一 404，不泄露对象是否存在 | 禁止查询与批准 |

如授权被撤销、超时或中转连接变更，已准备的临时身份失效并清理。准备中或已批准但未领取的任务使用条件更新转为 EXPIRED，与领取并发时以实际领取证据为准。若已领取，先停止后续敏感步骤。能证明无外部副作用时转 FAILED，不能证明则进入 UNKNOWN。查询禁止触发写操作。已过期任务的旧链接保留解释，重新申请须新编号、新幂等键和新的批准。HTTP 参考 [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110#section-15.5.5)。

首版不为减少一次重新确认而增加 Redis。未来若要求滚动发布无感，再评估可持久化的短期引用，仍须逐次检查原令牌、撤销、受众、设备、任务摘要和期限。多副本环境中，非原实例的内存未命中不能证明任务已失效，未实现可靠路由或共享状态时禁止宣称多副本无感。

依据为 [连接表](https://github.com/Chajian/openremotedesktop/blob/a8cef23/apps/server/src/relay/connection-registry.ts#L28-L49)、[普通操作记录](https://github.com/Chajian/openremotedesktop/blob/a8cef23/apps/server/src/operations/operation-repository.ts#L30-L56) 与 [HTTP 状态码](https://www.rfc-editor.org/rfc/rfc9110#section-15.5.5)。

## 7. 两个核心场景的实现规范

### 7.1 内网 SSH

| 路径 | 适用条件 | 凭据与执行位置 | 首版处理 |
|---|---|---|---|
| S1 企业内网、已有堡垒机或专网 | 受控执行环境可达目标及 KMS | 云端受信进程校验主机并登录。Agent 不参与 | 首选，先做只读磁盘查询 |
| S2 W 系统 OpenSSH 中转 | 仅集成。W 可达，网络所有者允许，具备受限入口与可验证的任务绑定 | W 只持有临时中转身份。Secrets 在中转内另建 SSH 连接，持有 QA 业务私钥 | 独立实验开关，任何一项证明失败即关闭 |
| S3 目标信任 SSH 用户 CA | 可以管理目标端信任，接受临时密钥和输出到达 W | W 本地临时密钥加限制账号和动作的短期证书 | 后续备选，不与 S2 同时默认启用 |

**S1 强制要求。** 预登记目标别名对应真实主机、端口、账号与可信公钥。首次指纹从独立管理渠道确认，变更需重新登记和审批。严格验证每跳。固定只读命令模板、固定可枚举参数、禁止自由 Shell、PTY 与代理转发。目标账号自身限制命令和权限。对输出做结构化提取、大小限制和字段白名单，拒绝把原始 stdout、stderr 或恶意文本作为模型指令。未命中模板时返回非敏感错误。参见 [主机认证](https://www.rfc-editor.org/rfc/rfc4251#section-4.1) 和 [OpenSSH 检查](https://man.openbsd.org/ssh_config#StrictHostKeyChecking)。

**SSH-02 · S2 授权顺序。** 仅在获准网络与受信设备上试验。准备阶段不得读取业务私钥或建立业务登录。用户同意准备后由原主体调用 prepare。若已有明确允许该类准备的策略，可省去首次提示。Core 只执行本地固定模板，不提供任意命令回调。

- 准备仅限已授权的正式设备。准备阶段不解密业务密钥，不建立到业务目标的连接。
- 将当前设备、Core 生成的连接代次、任务、服务端随机挑战、规范化临时公钥指纹、目标主机身份、动作和到期时间放入不可变授权记录。手机展示关键内容并以通行密钥确认。公钥来源必须关联服务端发出的具体准备任务。只接受该次回执，不能由模型自行填报。
- 让标准 SSH 认证验证私钥持有，入口核对实际认证公钥与批准记录相同，原子核销单次许可。换钥、换目标、换设备、连接替换、超时或重复领取均拒绝，旧批准不得迁移。内层目标仍须依据独立可信指纹验证。授权到期主动关闭已有连接。
- 持钥证明只表明对方能使用这把私钥。不能证明它由未被篡改的 设备 W 进程生成。若要求抵抗已失陷的同账号进程且缺少独立可信设备身份，S2 保持关闭。优先 S1 专网或堡垒机，不得擅自换路。仅暴露临时中转身份也不能据此推断已取得 QA 私钥或内网任意登录权。

最终确认之前不得发起 resume。审批后的首次有效 resume 才能领取，一次领取不能改变目标、指纹或连接代次。入口的服务端主机密钥、临时中转用户公钥和内层目标主机公钥分别验证。拒绝客户端提供的“已核验”断言。所有会话按任务终止并清理临时身份。

依据为 [现有会话检查](https://github.com/Chajian/openremotedesktop/blob/a8cef23/apps/server/src/relay/relay-route.ts#L88-L116)、[SSH 公钥认证](https://www.rfc-editor.org/rfc/rfc4252#section-7)、[SSH 主机身份](https://www.rfc-editor.org/rfc/rfc4251#section-4.1) 和 [OWASP 交易授权](https://cheatsheetseries.owasp.org/cheatsheets/Transaction_Authorization_Cheat_Sheet.html)。

中转入口禁止交互登录和任意目标代理，任务独享连接资源，监听不得面向公网。只允许批准的目标，网络出口策略和内层主机身份双重校验。限制监听地址不能证明远端最终目标。中转身份只用于搬运加密字节。内层登录完成前再查授权，外层、内层分别验证主机。限制同时连接数、流量及最长会话。到期和撤销主动断开，验证异常退出后无残留权限。不得将证书到期当作已建立连接终止。若无法可靠核验目标、限制复用、隔离旧执行器或证明及时清理，S2 不进入生产。使用 S1 或保留不支持。参见 [OpenSSH 监听限制](https://man.openbsd.org/sshd_config#PermitListen)、[会话限制](https://man.openbsd.org/sshd_config#MaxSessions) 与 [旧执行器恢复路径](https://github.com/Chajian/openremotedesktop/blob/a8cef23ee41a57562fe17bad94277327384ea068/apps/agent/src/relay/relay-client.ts#L252-L278)。

**S3 限制。** 企业管理的独立 CA 只向批准的临时公钥签发短有效期的受限证书。强制命令、主机策略和禁止转发要在目标侧实施。签发不等于一次性使用，需额外核销才可承诺单次登录。同账号进程可能访问临时身份，且结果可能进入旧缓存。[证书管理示例](https://developer.hashicorp.com/vault/docs/secrets/ssh/signed-ssh-certificates)

### 7.2 GitLab Runner

**R1 分配已有 Runner。** 先确认项目是否已有组 Runner 或符合条件的项目 Runner。按精确 GitLab 实例和项目 ID 查询归属、锁定、源与目标权限、保护范围、标签、执行器、并发、共享信任和签名资产影响。已有关系返回已满足。允许共享并获得明确批准后调用 [POST /projects/:id/runners](https://docs.gitlab.com/api/runners/#assign-a-runner-to-project)，再查目标项目是否可见。禁止自动解锁、扩大标签范围、更改其他项目配置或把专属签名 Runner 共享给不受信代码。无需交付 Runner Token。要求独立身份时不得静默降级到共享。

**R2 新建并注册。** 仅在隔离身份和管理通道通过验收后启用。选择受控独立机器、隔离虚拟机或受保护 OS 身份，确保 Agent 和不可信作业无法读取或替换配置、二进制、启动项、载入脚本及其父目录，也无法取得等价管理权限。独立目录不能代替独立权限。现有构建机不做原地迁移。Mac 首次引导需要预先准备 GUI 用户会话，不承诺手机远程完成空机初始化。[macOS 安装](https://docs.gitlab.com/runner/install/osx/) · [Shell 执行器安全](https://docs.gitlab.com/runner/executors/shell/#security)

| 业务阶段 | 执行动作及通过条件 | 失败处置 |
|---|---|---|
| PREFLIGHT | 核对实例版本、网络、项目权限、执行器、隔离账号、目录、加载配置的管理进程与现有构建基线。检测同目标冲突 | 任一缺失都在创建前停止 |
| CREATED | 使用满足现网权限要求且具备 create_runner 范围的身份调用 [POST /user/runners](https://docs.gitlab.com/api/users/#create-a-runner-linked-to-a-user)。把外部 ID 和一次返回的 Token 密文关联落库。已有 glrt 身份由用户从手机录入时跳过创建并独立核验项目 | 创建响应不明先对账。若身份已建但凭据丢失，走经批准的上游重置或清退，不盲目新建 |
| DELIVERED | 通过独立验证的目标管理连接交付给固定受控注册流程。真实令牌不得进入 CLI 参数、通用 Shell 文本、普通工具、输出、日志或构建脚本。若版本无安全输入路径则停止 | 已交付但本地状态不明时保留证据，禁止重放。收回上游权限需独立授权 |
| REGISTERED | 验证专用配置已由正确的管理进程加载，未更改其他 Runner 配置。禁止并发覆盖同一配置。核对 Runner 与 manager 关联 | 不能把“写入文件”当作“已上线”。只允许撤销本任务创建的身份和专属配置 |
| ONLINE / VERIFIED | 对照目标项目、Runner ID、管理器身份和标签，确认在线。QA 最后执行无敏感数据的独立验证作业。生产触发 CI 需另有明确授权 | 已上线但未验证要明确展示。现有构建受影响立即冻结新操作 |

**凭据生命周期。** 区分用于创建的 GitLab API 身份、Runner 长期认证身份和单个作业 Token。手机授权的一次性只约束本次任务。标准注册将身份写入本机配置，当前文档支持 token 字段引用环境变量，但未确认 每个目标版本的实际行为。不得依赖环境变量实现强隔离。拟定创建时只短暂加密保管交付材料，核验成功后清除交付副本，保留外部 ID 和轮换状态。用户明确选择长期云端保管的版本另行管理，不能默认持久化所有新 Token。已交付后由 Runner 和上游维持运行，不能让重启依赖实时联系 Secrets，不能用旧云端副本覆盖上游已轮换值。需要失效时在 GitLab 撤销或重置并核实本机清理。[令牌说明](https://docs.gitlab.com/security/tokens/#runner-authentication-tokens) · [配置与环境变量](https://docs.gitlab.com/runner/configuration/advanced-configuration/#use-environment-variables-for-sensitive-values) · [注册命令](https://docs.gitlab.com/runner/commands/#gitlab-runner-register)

## 8. 云端密钥与部署规范

**候选实现。** Node.js LTS、TypeScript、Fastify、受支持的 AWS Encryption SDK、SQLite。依赖锁定版本并单独做供应链检查。AWS 托管 KMS 为评审基线，区域、账号、费用、企业内网连接、数据驻留和出境审批尚未决定。若生产要求本地部署，替代 KMS 需重做身份、审计、恢复和权限验证。

1. QA 和生产分开账户或严格隔离角色、网络、计算和数据。各建一把 [对称加解密的客户管理密钥](https://docs.aws.amazon.com/kms/latest/developerguide/create-symmetric-cmk.html)，使用 KMS 生成材料。建议别名 alias/openremote-secrets-qa 和 alias/openremote-secrets-prod。运行时固定本环境完整 Key ARN，不接受客户端选择。
2. 专用 EC2 实例角色、IMDSv2、限制元数据服务访问。仅服务运行身份可对指定 ARN 执行 kms:GenerateDataKey 和 kms:Decrypt，结合上下文、密钥策略、IAM 和端点策略。管理、审计、恢复与运行角色分离。无长期 AWS 密钥、无 Core 解密权。使用 [实例角色](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_switch-role-ec2.html)、[KMS 私有端点](https://docs.aws.amazon.com/kms/latest/developerguide/kms-vpc-endpoint.html) 和 [单 keyring 权限表](https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/use-kms-keyring.html)。
3. 使用 [Node Encryption SDK](https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/js-examples.html) 的严格 keyring、显式 generatorKeyId、REQUIRE_ENCRYPT_REQUIRE_DECRYPT，每一版本一次全新信封加密，不启用明文数据密钥缓存。上下文包含 app、env、tenantId、ownerId、secretId、version 的不透明标识。解密后按服务端重建的预期字段逐项验证，允许 SDK 增加的字段。禁止业务原文进入 [明文上下文或审计](https://docs.aws.amazon.com/kms/latest/developerguide/encrypt_context.html)。仅在授权和目标校验后解密，最短保留内存，尽力清理缓冲区，不承诺 JS 堆绝对清零。
4. 使用独立域名与 HTTPS，内部路径限私网和服务证书。Secrets 配 AWS_REGION、KMS_KEY_ARN、DB_PATH 和受信目标清单。仅集成适配器配置 CORE_ISSUER 和服务证书。Core 只读本地扩展开关、固定受信服务地址和服务证书引用。配置无效时局部停用，不抛出导致 Core 退出的异常。手机页严格 CSP、no-store、no-referrer、禁止第三方脚本、请求正文日志和调试转储。审计仅记录非敏感 ID、动作和结果。
5. 开启 [KMS 自动轮换](https://docs.aws.amazon.com/kms/latest/developerguide/rotate-keys.html)，建议年度周期。业务密钥在上游新建、验证、切换、撤销，旧待办作废。建议主密钥删除等待 30 天并报警。每小时使用 [SQLite 在线备份](https://www.sqlite.org/backup.html) 生成加密快照，隔离保存 30 天。目标 RPO 1 小时、RTO 4 小时，尚未演练。恢复先冻结旧授权和队列，核验 Key ARN、最新撤销记录和上游状态。默认不重放。单区与单节点不保证区域灾备。

### 8.1 独立部署验收基线

1. 单独检出本仓库，构建和运行均不得读取 OpenRemote 源码、包、数据卷、DNS、共享网络或登录服务。规划一个应用进程、持久卷、可信 HTTPS 域名及密钥提供方。无需另装 Redis、Agent 或 MCP 客户端。基础设施提供的 TLS 和 KMS 仍是前置条件。
2. 建议环境变量为 SECRETS_MODE（默认 standalone）、PUBLIC_ORIGIN、DB_PATH、AWS_REGION、KMS_KEY_ARN。未配置 Core 参数应正常启动。禁止配置错误时静默切换授权来源。生产禁用模拟 KMS。服务仅向已批准的实际目标发起连接。
3. GET /healthz 只报告进程存活，GET /readyz 核验本地数据库、迁移和必填配置，不同步探测 Core。KMS 不可达时拒绝新加密和解密。仍应可查看必要状态、停用和撤销。单独报告依赖降级，不能误宣称解密正常。
4. 全新部署须完成本地身份引导、网页录入、目标绑定、申请、批准、执行、对账及重启复查。前述步骤是验收规范，当前无可直接运行的部署制品。
## 9. 可用性、安全验收和交付范围

- **N01 普通路径。** 未启用时不解析 Secrets DNS、不加载 KMS SDK、不发外部探针、不增加登录和配对步骤。启用后所有普通调用对 Secrets 和 KMS 的请求增量为零。原工具名称、Schema、协议与恢复语义保持一致。
- **N02 请求隔离。** 凭据适配层独立连接池，建议连接超时 500 ms，申请与回查总预算 2 秒，上限 10 并发、每账号 2，无界排队禁止。连续 3 次依赖故障后熔断 30 秒，半开单探测。业务拒绝不计入依赖故障。回调端独立限额，拒绝时立即失败。写操作零自动重试。以上不含异步任务耗时。[熔断模式](https://learn.microsoft.com/en-us/azure/architecture/patterns/circuit-breaker)
- **N03 运行边界。** 只读 SSH 建议最长 60 秒，临时中转最长 120 秒，Runner 注册核验最长 10 分钟。每个敏感阶段重新检查授权时效。批准后 60 秒指领取窗口。长任务一旦授权失效，不再启动下一敏感步骤。已发生的动作走对账。白名单结果建议不超过 8 KiB，超限拒绝或仅返回统计。
- **N04 故障门槛。** 每组故障相同负载对照至少 15 分钟及 1,000 次普通调用。归因于扩展的普通失败、WSS 中断和 DC 重启为零，P95 增幅不超过 10%。独立测试首次发布 Core 的重连影响。原 [内存连接表](https://github.com/Chajian/openremotedesktop/blob/a8cef23ee41a57562fe17bad94277327384ea068/apps/server/src/relay/connection-registry.ts#L21-L43) 和 [断连语义](https://github.com/Chajian/openremotedesktop/blob/a8cef23ee41a57562fe17bad94277327384ea068/apps/server/src/relay/request-broker.ts#L224-L245) 意味着重启可能中断在途任务。不能混同为 Secrets 宕机。
- **N05 泄露门槛。** 以一次性合成标记验证前后端、代理日志、追踪、进程参数、临时目录、MCP、WSS、回查缓存、崩溃报告、任务库、CloudTrail 和备份。除明确批准的内存使用点、目标受保护存储及密文外零明文命中。普通 Agent 无权读取新 Runner 身份为独立强制门槛。
- **N06 范围边界。** 共享 DNS、宿主机、Core 自身、企业网络、云区域、上游 GitLab 或 SSH 目标中断另计。隔离目标覆盖单一 Secrets 故障及其反压。原生中转仍共用部分资源，因此 S2 另测并可单独下线。

**发布判断。** 按实施计划的阶段与验收矩阵逐项签收。缺少证据标记为未验证。S2 或 R2 未通过时必须明确标注该场景尚不支持，不得宣称两个场景全部落地。
