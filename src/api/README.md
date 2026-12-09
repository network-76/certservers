# API 接口模块

本目录负责版本化 HTTP API 处理器，不负责监听套接字、全局路由选择或运行时依赖创建。HTTP 传输由 src/platform/http/ 提供；路由与请求级会话中间件由 src/adapters/inbound/http/router.c 统一编排；业务服务由 Bootstrap 装配。

## 主要处理器

| 文件 | 目标 | 职责 |
|---|---|---|
| health.c | cis_api | liveness/readiness 健康探针 |
| authentication.c | cis_api_authentication | 登录、注销、当前会话；安全 Cookie 和认证端点 CSRF 校验 |
| session_middleware.c | cis_api_session | 受保护管理 API 的会话验证、请求主体句柄创建/释放、统一同源和 CSRF 校验 |
| audit.c | cis_api_audit | 审计事件分页查询；使用 Router 传入的请求主体句柄 |
| authorization.c | cis_api_authorization | 请求级授权事务入口 |
| admin_access.c | cis_api_admin_access | 管理员账号、角色、角色权限和主体角色分配写 API |
| admin_access_query.c | cis_api_admin_access | 管理员账号、角色、权限点目录和分配查询 API |

认证、审计、授权和管理员权限管理 API 只在启用完整 Tongsuo 构建时接入。基础构建不应误报管理 API 已启用。

## 边界约束

- API 层只做 HTTP 参数解析、字段校验和响应序列化，不直接执行 SQL。
- Router 在认证端点分派后，对其他 /api/v1/ 管理请求统一执行会话中间件；健康探针不经过该中间件。
- 请求主体句柄由服务端中间件创建，只在本次请求有效；API 处理器不得从请求体、查询参数或路径中获取操作者 ID。
- 查询 API 必须通过授权事务检查精确权限点，再调用对应模块 Repository。
- 管理写 API 必须调用 cis_admin_access_execute()，由应用服务在同一事务中完成授权、业务写入和成功审计。
- 写请求的同源与 CSRF 防护由统一中间件执行，禁止各 API 自行实现不一致的校验。
- 会话令牌、密码、密码哈希和其他认证秘密不得写入响应、URL、日志或审计元数据。
- API 层不得操作密码学 SDK；新增管理账号的密码哈希通过身份认证应用服务调用部署时配置的密码派生端口。

## 主要路由

- POST /api/v1/auth/login
- POST /api/v1/auth/logout
- GET /api/v1/auth/session
- GET /api/v1/audit/events
- GET /api/v1/admin/accounts
- GET /api/v1/admin/roles
- GET /api/v1/admin/permissions
- GET /api/v1/admin/roles/{role_id}/permissions
- GET /api/v1/admin/assignments

管理写接口的完整方法、路径、请求字段和错误码见 docs/04-技术设计/35-管理员权限管理应用服务实现说明.md。认证与会话边界见 docs/04-技术设计/34-认证与会话管理模块设计.md。


## 密钥管理 API

- `key_management.c`：密钥列表、详情和备份副本摘要盘点只读 HTTP 适配器。
- 仅在密钥服务启用且完成启动自检后由 Router 注册。
- 使用当前会话主体执行 `key.manage` 全局权限检查；操作者身份不得从请求参数取得。
- Repository 采用非敏感摘要投影查询；API 不返回私钥密文、在线保护密钥 ID、硬件句柄或备份恢复材料。
- 当前开放 GET 密钥列表、密钥详情和指定 KEY-ID 的备份副本摘要盘点；不返回存储定位符、封装 DEK、nonce、tag 或硬件句柄。
- 备份、恢复、销毁等敏感写操作在二次验证、授权/审计事务和完整生命周期应用服务完成前不开放。

