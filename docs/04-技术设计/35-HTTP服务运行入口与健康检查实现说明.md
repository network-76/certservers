# HTTP 服务运行入口与健康检查实现说明

- 文档编号：TECH-RUNTIME-001
- 版本：V1.0
- 状态：Unix 域套接字 HTTP/1.1 传输、独立 HTTP 入站路由、Bootstrap 组合根、有限工作线程队列、优雅退出、健康检查、数据库连接池、可选企业目录认证服务对象，以及铜锁构建下的本地认证/会话/统一登录/审计查询服务集合创建和关闭已接入；管理端登录、注销、当前会话安全 DTO 和审计查询 API 已接入；请求级授权事务中间件基础已实现；证书等业务路由尚未接入授权保护
- 关联文档：[系统架构设计](00-系统架构设计.md)、[API 接口契约与错误码规范](10-API接口契约与错误码规范.md)、[模块接口与依赖关系设计](17-模块接口与依赖关系设计.md)、[测试策略与阶段验收标准](14-测试策略与阶段验收标准.md)

## 1. 本阶段目标

建立可实际运行的 CIS HTTP 接入进程，使 Nginx 可以通过 Unix 域套接字连接 C 服务，并提供独立于业务认证的存活/就绪探针。

本阶段交付 HTTP 传输基础设施、HTTP 入站路由适配器、Bootstrap 依赖装配、健康检查、数据库连接池和认证服务集合；HTTP 认证 API、会话 Cookie、CSRF 和证书业务仍按各自模块状态单独验收。

## 2. 运行结构

```text
浏览器
  |
  | HTTPS
  v
Nginx
  |
  | /run/cis/api.sock
  v
/usr/sbin/cis
  |
  +-- HTTP/1.1 请求解析
  +-- 有界连接队列
  +-- 固定数量工作线程
  +-- Bootstrap 组合根（配置/数据库/目录/认证服务）
  +-- HTTP 入站适配器（路由分发）
       +-- POST /api/v1/auth/login       (铜锁构建)
       +-- POST /api/v1/auth/logout      (铜锁构建)
       +-- GET  /api/v1/auth/session     (铜锁构建)
       +-- GET  /api/v1/audit/events     (铜锁构建)
       +-- GET  /api/v1/health/live
       +-- GET  /api/v1/health/ready
```

CIS 只监听 Unix 域套接字，不创建公网 TCP 监听端口。外部 TLS 由 Nginx 终止，内部 Unix Socket 不再叠加 TLS。

## 3. HTTP 服务接口

公共接口位于 `include/certservers/platform/http/server.h`，实现位于 `src/platform/http/server.c`，编译为 `cis_platform_http` 静态库。业务路由位于 `src/adapters/inbound/http/router.c`，编译为 `cis_http_inbound`，不属于传输服务。

- `cis_http_server_create()`：校验并复制套接字路径、权限、线程数、队列容量和请求体上限。
- `cis_http_server_run()`：创建监听套接字和工作线程，在调用线程中接收连接；同一服务对象只允许运行一次。
- `cis_http_server_stop()`：通知监听循环停止，并在退出阶段唤醒工作线程。
- `cis_http_server_destroy()`：释放服务对象；调用方必须先确保 `run()` 已返回，不得与运行线程并发销毁。
- `cis_http_request_header()`：大小写不敏感地读取请求头。

路由回调在工作线程中并发执行，必须保证线程安全。请求对象及请求体只在回调期间有效；响应对象由 HTTP 服务提供固定容量缓冲区，最大响应体为 64 KiB；另支持最多 8 个业务响应头，单个字段名最多 63 字节、字段值最多 2047 字节。字段名只允许 ASCII 字母、数字和连字符，字段值拒绝控制字符（包括 CR/LF），序列化前再次校验。

## 4. 请求处理约束

首版采用 HTTP/1.0、HTTP/1.1 单请求单连接模型，每次响应强制 `Connection: close`，暂不支持 Keep-Alive 和 HTTP 分块传输编码。

| 项目 | 首版限制 |
|---|---|
| 请求头总长度 | 最大 16 KiB |
| 请求头字段数量 | 最大 32 |
| 单个请求头名称 | 最大 63 字节 |
| 单个请求头值 | 最大 1023 字节 |
| 请求体 | 配置指定，最大 1 MiB |
| 工作线程 | 1–32，默认 4 |
| 等待队列 | 至少等于工作线程数，最大 128，默认 32 |
| 连接读写超时 | 5 秒 |
| 响应体 | 最大 64 KiB |
| 连接处理 | 每个连接只处理一个请求 |

首版只接受 `Content-Length` 请求体，拒绝 `Transfer-Encoding`。Content-Length 重复、非法、溢出或超过配置上限时拒绝请求。队列满时返回 HTTP 503，不无限创建线程或无限缓存连接。

解析失败返回统一错误响应，不把解析器内部错误、内存地址或系统调用细节返回客户端。所有响应设置 `Cache-Control: no-store` 和 `X-Content-Type-Options: nosniff`。

## 5. Unix 套接字安全

- 套接字路径必须是绝对路径，并且长度符合 `sockaddr_un.sun_path` 上限。
- 服务不主动创建父目录；部署由 systemd 创建 `/run/cis`。
- 套接字权限由 `server.socket_mode` 配置，示例为 `0660`；禁止其他用户访问。
- 服务进程以 `certservers:certservers` 运行，Nginx 工作进程应加入 `certservers` 组，才能访问该套接字。
- 实际监听套接字为 `/run/cis/api.sock`。部署模板通过 systemd 辅助命令建立 `/var/run/cis.sock` 符号链接供 Nginx 使用；在 Debian 中 `/var/run` 通常指向 `/run`。Nginx 配置应连接 `/var/run/cis.sock`，CIS 配置中的 `server.socket_path` 则保持 `/run/cis/api.sock`，二者不可混为同一个配置层次。
- 如果套接字路径已存在，bind 失败并停止启动；不得盲目删除可能属于另一个运行实例的套接字文件。
- 退出清理时会比较本进程创建的套接字设备号和 inode，只有路径仍指向原文件时才 unlink，避免删除被替换的路径。
- Unix Socket 来源不是管理员身份凭据；业务 API 仍须执行独立身份认证和授权。

## 6. 健康检查

健康检查路由位于 `include/certservers/api/health.h` 和 `src/api/health.c`，编译为 `cis_api`。

| 方法 | 路径 | 成功响应 | 语义 |
|---|---|---|---|
| GET | `/api/v1/health/live` | 200 `{"status":"alive"}` | 进程 HTTP 工作线程可响应 |
| GET | `/api/v1/health/ready` | 200 或 503 | 依赖初始化状态 |

就绪状态由 Bootstrap 提供，健康检查本身不自行猜测数据库、目录或密码服务是否可用。Bootstrap 初始化 MariaDB 连接池和已配置的目录认证服务；启用铜锁构建时还创建本地认证、会话、统一登录和审计查询服务集合。由于数据库迁移版本就绪检查尚未接入，`dependencies_ready=0`，就绪探针继续固定返回 503。这是有意的失败关闭行为，不能将当前版本部署状态标记为业务就绪。

未知路径返回 404；探针使用非 GET 方法返回 405。

## 7. 配置项

`config/cis.conf.example` 的 `[server]` 新增：

```ini
[server]
socket_path = /run/cis/api.sock
socket_mode = 0660
worker_count = 4
queue_capacity = 32
max_body_size = 65536
```

约束：

- `socket_path` 必须是绝对路径。
- `socket_mode` 使用八进制文本，默认/示例为 0660。
- `worker_count` 范围 1–32。
- `queue_capacity` 范围为 worker_count–128。
- `max_body_size` 范围 1–1048576 字节。

启动命令为 `/usr/sbin/cis --config /etc/cis/cis.conf`；不指定配置文件时默认使用 `/etc/cis/cis.conf`。Bootstrap 校验配置并创建运行时依赖；`src/main.c` 只负责命令行、信号和 HTTP 服务生命周期，通过 SIGINT/SIGTERM 执行有序退出。

## 8. 当前实现边界

本阶段完成：

- Unix 域套接字监听和权限设置；
- 有界工作线程与连接队列；
- HTTP 请求头、Content-Length 和请求体上限校验；
- 超时、过载响应、统一错误响应；
- liveness/readiness 路由；
- 铜锁构建下的本地/目录登录、注销、当前会话查询；
- HTTPS 同源 Origin 校验、Secure/HttpOnly 会话 Cookie、双提交 CSRF 校验；
- SIGINT/SIGTERM 停止与套接字安全清理；
- MariaDB Unix Socket 连接池配置装载、启动前连接验证和有序关闭；
- HTTP 集成测试覆盖正常请求、就绪失败关闭、未知路径和套接字清理。认证 API 已接入代码，但尚未完成真实 Tongsuo/MariaDB 环境的端到端测试。

尚未完成：

- 数据库迁移自动执行和 schema 版本就绪检查；
- 将通用请求级授权事务入口接入各证书及管理业务路由；
- 认证 API 的自动化端到端测试（需目标 Tongsuo/MariaDB 环境）；
- 审计查询 API 已完成参数映射、请求级会话认证、应用服务授权及 JSON 序列化；
- 证书申请、签发、状态和管理 API；
- 多请求 Keep-Alive、分块传输编码和文件流式下载。

这些功能必须在后续模块实现后接入，不得在 HTTP 层直接写 SQL 或调用密码引擎。

## 9. 数据库运行时配置与生命周期

新增运行时数据库适配模块 include/certservers/runtime/database.h、src/runtime/database.c，构建为 cis_runtime_database。模块将 cis.conf 的 [database] 配置映射到既有 cis_db_open()，不向 HTTP 层暴露 Connector/C 类型。

数据库配置使用 socket_path、name、user、password_file、pool_min、pool_max 及连接/读写超时。首版只支持 MariaDB Unix Socket；不支持未配置 TLS 的远程 TCP。示例配置已从原 host/port 改为 socket_path，与底层连接池能力保持一致。

密码文件通过 O_NOFOLLOW 打开，必须为普通文件，属主为 root 或当前服务 UID，拒绝组/其他用户写入及其他用户读取，最大 4096 字节并去除末尾换行。临时密码缓冲区在调用 cis_db_open() 后立即清理；连接池内部仍按数据库模块既有规则锁定并清理密码副本。

主程序在创建 HTTP 服务前初始化数据库连接池；若配置 [ldap].url，则同时装载企业目录认证服务配置及服务账号凭据。数据库或已配置的目录服务参数/秘密文件不可用时拒绝启动。LDAP 服务器的网络可达性在员工登录时检查，不在进程启动时进行探测。HTTP 服务退出后先销毁路由上下文，再由 Bootstrap 按依赖逆序销毁认证服务集合、目录认证服务对象并擦除服务账号密码，最后等待活动事务结束并关闭数据库连接池。数据库和认证服务集合可用不代表业务就绪：业务授权中间件及数据库迁移版本就绪检查尚未接入；审计查询 API 已接入；登录、会话 Cookie、CSRF 和逐请求会话验证已接入，因此 readiness 仍返回 503。

## 10. 测试

新增 `http_server_integration`，启动真实 Unix Socket 服务并发起 HTTP 请求，检查：

1. GET liveness 返回 200 和 alive；
2. 依赖未就绪时 GET readiness 返回 503；
3. 未知路径返回 404；
4. 服务停止后清理自己创建的套接字文件。

此前 HTTP 基础设施里程碑 Debian 13 x86_64 运行 #48109144149 已通过：构建成功、26/26 CTest 全部通过，GCC 静态分析无警告。本次新增数据库运行时配置和连接池生命周期后，应在该功能里程碑统一执行构建与测试；麒麟 V10 ARM64 的原生运行和 Nginx 组权限仍需目标环境验收。


本次增加 runtime_database_config_smoke，验证数据库配置存在但密码文件缺失时启动依赖初始化失败关闭，且不产生半初始化连接池。该测试不连接真实 MariaDB；连接池真实连通性仍由既有 MariaDB 集成环境及目标设备验收覆盖。


## 11. 认证服务集合生命周期

在启用铜锁构建时，主进程创建 `cis_runtime_authentication`，统一装配本地管理账号认证、会话应用服务、统一登录编排和审计查询服务。企业目录认证对象由主进程独立拥有并借给统一登录服务。

服务退出顺序：停止 HTTP 工作线程 → 销毁认证运行时集合（审计查询、统一登录、会话、本地认证）→ 销毁企业目录认证服务并清理绑定密码 → 等待并关闭数据库连接池。

认证配置位于 `[authentication]`，包括连续失败阈值、锁定时长、会话空闲超时和绝对有效期。空闲超时必须小于等于绝对有效期。当前 HTTP 路由已接入登录、注销、当前会话和审计事件查询；通用请求级授权事务入口已实现，但证书等业务路由尚未接入；数据库迁移版本就绪检查也未完成，因此 readiness 仍保持 503。


## 12. 业务响应头扩展

HTTP 响应结构增加有界业务响应头数组，最多 8 项。路由可通过该能力设置 `Set-Cookie`、`WWW-Authenticate` 等响应头。响应头名称仅接受 ASCII 字母、数字和连字符；值拒绝控制字符（包括 CR/LF）。Content-Type 同样拒绝 CR/LF。该扩展已用于认证路由的会话 Cookie 设置和清除。


## 13. 管理端认证 API 接入

启用铜锁构建时，`cis_api_authentication` 静态库提供登录、注销和当前会话路由，并由主路由在健康检查之前分派。登录 JSON 只接受 `provider`、`login_name`、`password` 三个字符串字段，provider 为 `local` 或 `directory`。密码解析支持 JSON 转义及 Unicode 代理对，密码缓冲区在请求结束时清理。登录要求 HTTPS 同源 Origin；会话令牌通过 `cis_session` Secure/HttpOnly/SameSite=Strict Cookie 交付，Max-Age 与服务端绝对有效期一致；CSRF Cookie 为非 HttpOnly。注销要求同源 Origin 和 Cookie/请求头双提交 CSRF 值常量时间相等。当前会话接口每次调用会重新验证 Cookie 中的会话令牌，并释放请求级主体句柄。

当前会话 API 返回认证状态、主体类型、显示名和当前有效角色分配摘要；主体行在 READ COMMITTED 写事务中锁定并核对授权版本后读取角色，避免并发授权变更造成不一致；不暴露主体数据库主键、目录稳定身份标识、授权版本或凭据。角色摘要最多返回 32 项，超限失败关闭。无铜锁构建不包含认证 HTTP 路由，readiness 继续失败关闭。


## 14. 审计查询 HTTP API 接入

铜锁构建下新增 `cis_api_audit`，由主路由在认证 API 之后、健康检查之前分派。接口为 `GET /api/v1/audit/events`，使用 `cis_session` Cookie 每请求重新认证，随后将不透明主体句柄交给 `cis_audit_query_execute()`。HTTP 层不读取数据库、不解析角色、不自行执行授权。

查询支持页大小、UTC 毫秒时间范围、主体类型/标识、操作代码、对象类型/标识、结果代码和复合游标。严格拒绝未知/重复参数、非法百分号编码、控制字符、数值溢出及不完整游标。响应采用固定容量 JSON 序列化；metadata 以 JSON 值形式输出。审计查询权限拒绝映射为 403，未认证映射为 401，依赖故障映射为 503。客户端地址只读取 Nginx 注入的唯一 `X-Real-IP`，并通过 IPv4/IPv6 格式校验；Unix Socket 对端标记不作为浏览器 IP。审计查询访问成功/拒绝事件由应用服务按既定事务语义写入。

业务授权中间件、schema 版本就绪检查仍未完成，readiness 继续保持 503。


## 15. 请求级业务授权事务中间件

新增 \`cis_api_authorization\`，提供 \`cis_api_authorization_begin/commit/rollback\`。业务路由在完成当前请求会话认证后，使用服务端固定的权限代码、资源类型和授权范围开始 READ COMMITTED 可写事务。中间件调用 \`cis_authz_check()\`，授权通过时将仍持有主体行锁的事务交给业务处理器；授权拒绝或检查失败时自动回滚并销毁事务，不向业务代码交付事务句柄。

受保护业务的 Repository 操作和成功审计事件必须在该事务中执行，最后统一提交；任何失败均回滚。不得在事务外先检查权限再执行写操作。审计查询是明确例外：它的应用服务已经封装授权、拒绝审计、查询和成功访问审计，不应重复套用中间件。

当前已完成通用事务入口，但证书申请、签发、吊销等业务 HTTP 路由尚未接入，不能因此宣称这些业务端点已经具备授权保护。拒绝审计事件仍由具体业务应用服务负责按其业务上下文记录。


## 16. HTTP 路由与 Bootstrap 组合根

当前实现将三层职责明确分开：

1. `cis_platform_http` 只处理 HTTP/1.1、Unix 域套接字、连接队列和工作线程，通过回调交付请求。
2. `cis_http_inbound` 负责 API 路由选择，按认证、审计、健康检查顺序分派；路由上下文只借用业务运行时服务。
3. `cis_bootstrap` 是唯一组合根，负责配置、数据库连接池、目录认证服务、可选认证服务集合和 HTTP 配置的创建、注入、失败回滚及销毁。

`src/main.c` 不再包含 API、数据库、LDAP 或业务应用服务头文件。正常退出顺序为：停止并销毁 HTTP 传输服务、销毁路由上下文、销毁 Bootstrap 运行时。数据库 schema 版本就绪检查尚未接入，因此 Bootstrap 成功也不会将 readiness 改为就绪；当前仍返回 503。
