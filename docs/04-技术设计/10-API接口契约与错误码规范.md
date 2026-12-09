# API 接口契约与错误码规范

- 文档编号：TECH-API-001
- 状态：首期接口契约基线；Unix Socket HTTP 传输层和健康检查已实现，业务 API 按模块逐步接入
- 适用范围：CIS 管理界面、申请者入口、内部后台任务及受控自动下载服务
- API 根路径：`/api/v1`
- 数据格式：UTF-8 JSON；文件下载接口除外

## 1. 设计原则

1. API 是业务边界，不允许前端直接访问 MariaDB、密码设备或私钥存储。
2. 所有权限、目录授权、模板版本、申请状态和证书归属检查必须在服务端执行。
3. 资源使用独立业务编号，对外不暴露连续自增数据库主键。
4. 统一使用 HTTPS 对外提供服务；管理 API 经 Nginx 反向代理至 C 服务 Unix 域套接字。
5. 请求和响应不得包含明文私钥、LDAP 密码、设备 PIN、P12 保护密码或密钥备份口令。
6. 写操作应明确幂等语义；有外部副作用的操作必须落后台任务并可查询结果。
7. API 版本只表示接口兼容版本，不等同于模板、策略、签发配置或交付方案版本。

## 2. 通用请求约定

### 2.1 路径与方法

- 路径使用小写英文资源名和连字符；资源集合使用复数名词。
- GET 查询资源；POST 创建资源或执行明确动作；PATCH 局部修改；PUT 仅用于完整替换且接口明确允许时；DELETE 仅用于可删除的草稿或配置对象。
- 已发布的模板、策略、签发配置和交付方案版本不可原位修改；修改必须创建新版本。
- 对证书吊销、密钥销毁、备份恢复、配置发布等敏感动作使用明确动作端点，不使用语义模糊的通用更新接口。

### 2.2 请求头

| 请求头 | 用途 | 规则 |
|---|---|---|
| Content-Type | 请求格式 | JSON 写操作使用 application/json; charset=utf-8 |
| Accept | 响应格式 | 默认 application/json |
| Authorization | 管理员/会话认证 | 按部署的会话认证方案携带，不在 URL 中传递令牌 |
| X-Request-ID | 请求追踪 | 客户端可提供；服务端必须生成或校验并回传 |
| Idempotency-Key | 写操作幂等 | 创建申请、提交审批、吊销申请、执行吊销及触发异步任务时按接口要求提供 |
| If-Match | 并发控制 | 修改可变配置时使用资源版本或 ETag，防止覆盖他人更新 |

不得将密码、令牌或密钥材料放入 URL、查询参数或 Referer 可传播位置。

### 2.3 JSON 字段约定

- 字段名使用 lower_snake_case。
- 时间统一使用带时区的 RFC 3339 格式；数据库内部统一存 UTC。
- 金额/计数等数值不得用本地化字符串表示。
- 枚举值使用文档定义的大写英文标识；展示文案由前端本地化。
- 未知字段：读响应时客户端应忽略；写请求中服务端对不允许的未知字段应返回参数错误，避免拼写错误被静默接受。
- 空值与字段缺省必须区分；PATCH 中缺省表示不修改，显式 null 仅在字段允许清空时使用。

## 3. 通用响应结构

成功响应使用统一外层结构：

```json
{
  "request_id": "req_...",
  "data": {},
  "meta": {}
}
```

- `data` 为资源或操作结果；无返回主体时可为空对象。
- `meta` 用于分页、统计或版本信息；无元数据时为空对象。
- 文件下载响应使用正确的 Content-Type、Content-Disposition 和缓存策略，不套 JSON 外层。

失败响应：

```json
{
  "request_id": "req_...",
  "error": {
    "code": "APPLICATION_NOT_FOUND",
    "message": "申请记录不存在",
    "details": {}
  }
}
```

message 是可展示的简要说明；details 仅包含可安全披露的字段错误或处理提示，不返回堆栈、SQL、内部路径、密码设备细节或秘密材料。

## 4. 分页、排序与筛选

- 列表接口统一采用 `page`（从 1 开始）和 `page_size`；默认 20，最大 100。
- 返回 `meta.pagination`：page、page_size、total、total_pages。
- 排序参数采用显式白名单字段和 asc/desc；禁止把客户端传入字段直接拼接 SQL。
- 筛选参数按接口定义；日期范围使用 RFC 3339 时间。
- 大数据量审计、证书和目录列表后续可增加基于稳定游标的分页，但同一接口不得混用两种分页语义。

## 5. 认证与授权

### 5.1 人员申请者

- 企业目录人员通过 LDAP 用户名和密码认证；平台服务端执行用户搜索和用户 Bind 验证。
- 用户密码仅在认证请求处理期间使用，不写入日志、数据库、缓存或审计。
- 登录成功后建立受保护会话；会话应具备过期、注销、更新和失效机制。
- 普通申请者只可访问本人或明确授权范围内的申请、证书和交付项。

### 5.2 管理员

- 管理员账号由 CIS 本地管理，按管理员、操作员、审计员角色和细粒度权限授权。
- 管理员角色不能仅依赖前端隐藏菜单；每个 API 必须执行服务端权限检查。
- 审计员仅获得审计查询权限，不因此自动获得证书业务详情或密钥操作权限。
- 操作员不得管理密钥；可在授权范围内执行证书签发和吊销。

### 5.3 会话安全

会话 Cookie 应设置 Secure、HttpOnly 和适当的 SameSite 属性；状态变更请求实施 CSRF 防护。登录、失败认证和敏感操作应限速并记录安全事件。会话令牌不得写入应用日志。

## 6. 首期资源端点目录

当前已实现的基础探针：

| 方法 | 路径 | 用途 | 状态 |
|---|---|---|---|
| GET | /api/v1/health/live | 进程存活检查 | 已实现 |
| GET | /api/v1/health/ready | 依赖就绪检查；依赖未初始化时返回 503 | 已实现 |

除上述健康检查外，下表列出资源端点目录。认证、审计、管理员权限和密钥摘要查询的当前实现状态以本文件第 10.1 至 10.6 节为准；其余端点仍属于设计目录，不代表已经实现。

以下定义资源边界和建议路径。具体字段、过滤条件和响应 DTO 在对应模块实现前补齐，不允许开发人员自行创造重复接口。

| 资源 | 方法与路径 | 用途 |
|---|---|---|
| 登录 | POST /api/v1/auth/login | LDAP 人员或本地管理员登录 |
| 注销 | POST /api/v1/auth/logout | 注销当前会话 |
| 审计事件 | GET /api/v1/audit/events | 按权限分页查询审计事件 |
| 密钥集合 | GET /api/v1/admin/keys | 管理员分页查询密钥非敏感摘要 |
| 密钥详情 | GET /api/v1/admin/keys/{key_id} | 查询指定密钥的非敏感摘要 |
| 密钥备份副本 | GET /api/v1/admin/keys/{key_id}/backups | 查询指定密钥的备份副本摘要 |
| 当前会话 | GET /api/v1/auth/session | 查询当前会话主体展示信息和角色分配摘要 |
| 目录人员 | GET /api/v1/directory/persons | 查询同步人员 |
| 目录设备 | GET /api/v1/directory/devices | 查询当前用户可见设备 |
| 可申请网络 | GET /api/v1/authorization/networks | 获取当前主体可申请网络 |
| 可用模板 | GET /api/v1/templates/available | 获取当前主体可用模板及版本 |
| 模板详情 | GET /api/v1/templates/{template_no}/versions/{version} | 获取不可变模板版本 |
| 申请集合 | GET /api/v1/applications | 查询有权查看的申请 |
| 创建申请草稿 | POST /api/v1/applications | 创建 DRAFT 草稿，不触发策略决策、审批或签发 |
| 申请详情 | GET /api/v1/applications/{application_no} | 获取申请及状态摘要 |
| 提交申请 | POST /api/v1/applications/{application_no}/submit | 提交草稿，触发身份/目录/网络授权/模板校验和策略决策 |
| 审批任务 | GET /api/v1/approval-tasks | 查询当前审批人可处理任务 |
| 审批动作 | POST /api/v1/approval-tasks/{task_no}/actions | 批准、拒绝或退回补充 |
| 证书集合 | GET /api/v1/certificates | 按权限查询证书 |
| 证书详情 | GET /api/v1/certificates/{certificate_no} | 查询证书详情 |
| 吊销申请 | POST /api/v1/certificates/{certificate_no}/revocation-requests | 提交吊销申请 |
| 吊销执行 | POST /api/v1/certificates/{certificate_no}/revoke | 管理员或获授权操作员执行吊销 |
| 交付清单 | GET /api/v1/applications/{application_no}/delivery-manifest | 查询本申请交付清单 |
| 交付下载 | POST /api/v1/delivery-items/{item_no}/download | 申请受控下载并记录事件 |
| 异步任务 | GET /api/v1/tasks/{task_no} | 查询后台任务状态 |

管理员配置类端点按网络注册中心、模板、签发管理、密码服务、系统管理分别定义；不得把内部配置接口暴露给普通申请者。

## 7. 错误码基线

HTTP 状态码表达协议层结果，业务错误码表达稳定业务原因。客户端不得只依赖 message 判断业务分支。

| HTTP | 错误码 | 含义 |
|---|---|---|
| 400 | INVALID_ARGUMENT | 参数格式或字段校验失败 |
| 400 | INVALID_STATE_TRANSITION | 当前状态不允许执行该操作 |
| 401 | AUTHENTICATION_REQUIRED | 未认证或会话失效 |
| 401 | AUTHENTICATION_FAILED | 身份认证失败 |
| 403 | PERMISSION_DENIED | 已认证但无操作权限 |
| 403 | SUBJECT_NOT_AUTHORIZED | 申请主体不满足授权条件 |
| 404 | RESOURCE_NOT_FOUND | 资源不存在或不可见 |
| 409 | RESOURCE_CONFLICT | 唯一约束、状态或并发冲突 |
| 409 | IDEMPOTENCY_CONFLICT | 同一幂等键对应不同请求内容 |
| 409 | POLICY_DENIED | 策略明确拒绝 |
| 422 | TEMPLATE_VALIDATION_FAILED | 模板字段或证书规则校验失败 |
| 422 | CSR_VALIDATION_FAILED | CSR 签名、公钥或字段校验失败 |
| 422 | NETWORK_AUTHORIZATION_FAILED | 网络授权失败或存在网络映射冲突 |
| 423 | RESOURCE_LOCKED | 资源正在执行互斥操作 |
| 429 | RATE_LIMITED | 请求超过限速阈值 |
| 依场景 | DIRECTORY_UNAVAILABLE | LDAP 不可用，不能确认身份或授权 |
| 依场景 | CRYPTO_SERVICE_UNAVAILABLE | 密码服务不可用 |
| 依场景 | TASK_FAILED | 后台任务执行失败 |
| 500 | INTERNAL_ERROR | 未预期内部错误 |
| 503 | SERVICE_UNAVAILABLE | 服务暂不可用 |

LDAP、密码服务等依赖故障应返回稳定错误码和可重试提示，不得返回上游原始凭据、详细网络拓扑或设备内部错误信息。

## 8. 幂等与并发控制

- 同一 Idempotency-Key 与相同请求摘要重复提交，返回首次请求的业务结果或任务编号。
- 同一 Idempotency-Key 对应不同请求摘要，返回 IDEMPOTENCY_CONFLICT。
- 幂等记录应绑定调用主体、接口操作类型和请求摘要，并设置足够的保留期限；证书签发、吊销等关键操作的幂等证据不得早于业务审计记录清理。
- 配置修改使用 If-Match 或 row_version；版本冲突返回 409，不允许静默覆盖。
- 异步操作返回 task_no；客户端通过任务查询端点获知最终结果，不以 HTTP 请求超时推断业务失败。

## 9. 安全与兼容性要求

- 所有接口执行输入长度、类型、枚举、范围和编码校验。
- SQL 必须使用参数化语句；LDAP 过滤条件必须按 RFC 4515 转义。
- 下载接口必须先校验证书归属、交付角色、证书状态和交付清单。
- 对外错误不泄露内部堆栈、文件路径、SQL、私钥存储位置或密码设备信息。
- API 破坏性变更必须提升主版本路径或提供兼容迁移期；新增可选字段优先保持向后兼容。
- OpenAPI 描述文件、错误码定义和接口测试必须与实现一同提交。

## 10. 接口完成验收

- [ ] 每个端点均有认证要求、权限要求和主体数据范围定义。
- [ ] 请求/响应 DTO、字段约束和枚举均有机器可读描述。
- [ ] 成功、参数错误、权限拒绝、状态冲突、依赖故障均有测试。
- [ ] 写操作幂等键及并发控制经过重复请求和并发测试。
- [ ] 错误响应不包含敏感信息。
- [ ] OpenAPI 文件通过格式校验，接口实现与契约一致。


### 6.1 HTTP 传输层当前限制

首版仅支持 HTTP/1.0、HTTP/1.1 单请求单连接，强制关闭连接；仅接受 Content-Length 请求体，不支持 Keep-Alive 和 Transfer-Encoding 分块请求体。请求头最大 16 KiB、字段最多 32 个、请求体由配置限制且最高 1 MiB，工作线程与连接队列均有界。HTTP 传输层不因 Unix Socket 来源自动赋予身份，业务路由必须自行执行认证和授权。详见《HTTP 服务运行入口与健康检查实现说明》。


### 10.1 管理端认证 API 首版实现契约

- `POST /api/v1/auth/login` 请求 JSON 字段为 `provider`（`local` 或 `directory`）、`login_name`、`password`；未知字段、重复字段、缺失字段、非法转义和尾随逗号均拒绝。登录必须提供与 Host 同源的 HTTPS `Origin`。
- 登录成功只返回 `data.authenticated=true`，会话令牌不进入 JSON；通过 `cis_session` Cookie 返回，属性为 `Secure; HttpOnly; SameSite=Strict; Path=/api/v1`，Max-Age 与服务端会话绝对有效期一致。另设置非 HttpOnly 的 `cis_csrf` Cookie，供前端读取。
- `GET /api/v1/auth/session` 从会话 Cookie 认证当前请求，返回认证状态、主体类型、显示名及当前有效角色分配摘要；每次请求重新加载主体句柄并在响应前释放，不暴露数据库主体主键、目录稳定标识或授权版本。
- `POST /api/v1/auth/logout` 必须同时校验 HTTPS 同源 Origin、`cis_csrf` Cookie 与 `X-CIS-CSRF` 请求头；CSRF 值采用常量时间比较。成功后撤销服务端会话并清除两个 Cookie。
- Cookie 均为 host-only，不设置 Domain。会话令牌不写日志，不进入 URL 或 JSON；登录失败统一映射为认证失败，不区分本地账号、目录账号和密码错误细节。


### 10.2 审计事件查询 API 首版实现契约

- 路径：`GET /api/v1/audit/events`；必须携带有效的 `cis_session` Cookie。
- 查询参数：`page_size`（1–200，缺省 50）、`from_utc_ms`、`to_utc_ms`、`actor_type`、`actor_id`、`action_code`、`object_type`、`object_id`、`result_code`、`before_utc_ms`、`before_event_id`。
- 时间值为 UTC Unix 毫秒；游标时间和事件 ID 必须同时提供。分页顺序为发生时间倒序、事件 ID 倒序。`actor_type`：1 用户、2 系统任务、3 内部服务；`result_code`：1 成功、2 失败、3 拒绝。
- 参数解析拒绝未知参数、重复参数、空值、非法百分号编码、控制字符、数值溢出和不完整游标。
- 每个请求重新验证会话并创建请求级主体句柄；主体句柄不跨请求缓存，也不暴露主体数据库主键。
- `audit.event.read` 全局权限由审计查询应用服务检查；HTTP 层不得根据角色名称自行放行。权限拒绝返回 403，未认证返回 401。
- 查询成功后，应用服务在独立事务记录 `audit.query`；拒绝时尽力记录 `audit.query.denied`。查询访问审计写入失败时应用服务失败关闭。
- 响应只包含事件 DTO 字段，不返回数据库内部列、主体内部句柄或敏感凭据。metadata 作为 JSON 值输出，不进行二次字符串化；无 metadata 时返回 `null`。响应受 HTTP 64 KiB 上限约束，客户端可减小 page_size 避免单页响应过大。


### 10.3 当前会话安全展示 DTO

`GET /api/v1/auth/session` 返回 `principal_type`、`display_name` 和 `roles`。主体类型：1 本地管理员、2 目录人员、3 内部服务。显示名不存在时为 JSON `null`。角色数组仅包含当前启用、在有效期内且所属角色启用的分配，每项包含角色代码、显示名称、范围类型和范围对象标识。范围类型：1 全局、2 AS 网络、3 目录组。

DTO 不返回主体数据库主键、目录稳定身份标识、授权版本、会话记录 ID、权限内部主键或凭据。主体行通过 READ COMMITTED 写事务 `SELECT FOR UPDATE` 锁定，核对请求句柄中的授权版本后读取角色列表；授权变更必须递增同一主体授权版本，因此主体信息与角色分配在同一锁保护下保持一致。角色分配最多返回 32 项；超出上限不截断，按失败关闭处理。


### 10.4 业务 API 请求级授权事务约定

除审计查询等由应用服务内部完整封装授权与事务语义的专用接口外，业务 HTTP 路由必须使用 \`cis_api_authorization_begin()\` 开始授权事务。参数中的主体必须来自当前请求的会话认证结果；权限代码、资源类型和授权范围必须由服务端路由/业务规则确定，不能采用客户端直接提交的主体 ID、角色名或任意权限代码。

授权事务固定为 READ COMMITTED 可写事务。授权通过后，主体记录锁保持到事务结束；业务 Repository 操作、成功审计事件追加必须复用该事务。所有步骤成功后调用 \`cis_api_authorization_commit()\`；任何业务校验、Repository 或审计步骤失败时调用 \`cis_api_authorization_rollback()\`。授权明确拒绝返回 \`CIS_ERR_PERMISSION_DENIED\`，不向业务处理器交付事务。数据库故障与句柄失效不得降级为放行。

审计查询路由不得再套此中间件：\`cis_audit_query_execute()\` 已经在内部执行授权、查询、拒绝审计及成功访问审计，并维护其既定事务边界。中间件是后续业务路由接入的统一入口，不代表尚未接入的证书业务端点已经具备授权保护。


### 10.5 管理端统一会话中间件契约

除登录、注销、当前会话和健康探针外，所有 `/api/v1/` 管理 API 均由 HTTP Router 统一执行会话中间件。中间件从唯一 `cis_session` Cookie 提取令牌，调用会话应用服务验证撤销状态、空闲/绝对有效期、主体启用状态及授权版本，并为当前请求创建主体句柄。处理器不得从请求体或查询参数接收操作者主体 ID、角色、权限或授权版本。

GET、HEAD、OPTIONS 请求不要求 CSRF 请求头；其他方法必须同时满足 HTTPS 同源 Origin、host-only `cis_csrf` Cookie 和 `X-CIS-CSRF` 请求头。CSRF Cookie 与请求头均为 64 位十六进制，比较使用常量时间算法。Origin 缺失、重复、非 HTTPS、与 Host 不同源，或 CSRF 值缺失/重复/不匹配时返回 403。

主体句柄只在路由回调期间有效。路由必须在处理器返回后释放句柄；处理器不得缓存或转交到后台任务。健康探针不经过管理会话中间件，认证端点使用其各自定义的认证/CSRF 规则。所有其他管理 API 即使路由尚未注册，也必须先经过会话验证，避免未知管理路径意外成为未认证入口。

HTTP Router 负责身份认证上下文建立，不代替业务授权。每个管理查询仍须按最小权限点执行授权；每个管理写操作必须由管理员权限管理应用服务在同一事务中完成授权、数据变更和成功审计。 本节所述会话中间件只负责身份验证、请求主体句柄生命周期和 CSRF，不等同于 cis_api_authorization 的授权事务辅助器。审计查询经过会话中间件后，仍由 cis_audit_query_execute() 自己完成授权、查询及审计事务，不重复开启授权事务。


### 10.6 密钥管理只读 API 首版契约

密钥管理 API 仅在密钥服务完成启动自检并启用后注册；所有端点要求当前管理会话，并由服务端执行全局 `key.manage` 权限检查。当前首版开放密钥摘要查询和指定密钥的备份副本摘要盘点，不提供通过 HTTP 生成、备份、恢复或销毁密钥的入口；这些敏感写操作必须等到二次验证、授权、审计和完整生命周期应用服务接通后再开放。

| 方法 | 路径 | 用途 |
|---|---|---|
| GET | `/api/v1/admin/keys` | 分页查询密钥非敏感摘要 |
| GET | `/api/v1/admin/keys/{key_id}` | 查询指定 KEY-ID 的非敏感摘要 |

列表查询参数：
- `limit`：每页数量，缺省 20，范围 1–99。
- `offset`：从零开始的偏移量，缺省 0。
- `usage`：可选，`SIGN` 或 `ENCRYPT`。
- `state`：可选，`ACTIVE`、`DESTROYING` 或 `DESTROYED`。

密钥响应字段仅包含 `key_id`、`algorithm`、`key_usage`、`protection_mode`、`storage_kind`、`lifecycle_state`、`owner_object_type` 和 `owner_object_id`。备份副本响应仅包含 `backup_id`、`key_id` 和 `lifecycle_state`。列表通过 `has_more` 与 `next_offset` 返回下一页信息。

Repository 为密钥列表、密钥详情和备份副本盘点提供专用摘要投影 SQL，查询语句不选择私钥密文、在线保护密钥 ID、硬件句柄、备份文件定位符或备份恢复材料。API 不返回数据库内部主键，也不将完整记录缓冲区序列化到响应。

普通申请者、操作员和审计员不能访问密钥管理页面或 API。操作员办理证书业务时，未来业务应用服务可以在后台按业务授权调用密钥能力，但不因此获得密钥管理查询权限。

