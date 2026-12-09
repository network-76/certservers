# 身份与权限 AuthRepository 实现说明

- 文档编号：TECH-AUTHZ-004
- 版本：V1.0
- 状态：管理员账号、角色、权限点、角色关联的查询 Repository 和统一授权/审计写应用服务已实现首版；管理端 HTTP API 路由尚待接入；本次新增代码尚未构建验证；麒麟 V10 ARM64 / MariaDB 10.3.39 专项验证待完成
- 关联文档：[统一身份主体与权限检查接口设计](29-统一身份主体与权限检查接口设计.md)、[管理账号、角色与权限数据模型设计](30-管理账号角色与权限数据模型设计.md)、[身份与权限 Repository 首期实现说明](31-身份与权限Repository首期实现说明.md)

## 1. 实现文件

- 公共接口：`include/certservers/repository/auth.h`
- 写接口实现：`src/repository/auth.c`
- 主体查询接口：`include/certservers/repository/auth_query.h`
- 主体查询实现：`src/repository/auth_query.c`
- 管理查询接口：`include/certservers/repository/auth_management.h`
- 管理查询实现：`src/repository/auth_management.c`
- 管理应用服务接口：`include/certservers/application/admin_access.h`
- 管理应用服务实现：`src/application/admin_access.c`
- 公共头文件检查：`tests/unit/public_header_auth.c`
- MariaDB 集成测试：`tests/integration/auth_repository_integration.c`

所有函数借用调用方事务，不自行开始、提交或回滚事务。Repository 不负责身份认证、会话创建、权限业务策略或安全审计写入。

## 2. 首批接口

| 接口 | 职责 |
|---|---|
| `cis_auth_repository_create_principal` | 创建统一主体 |
| `cis_auth_repository_set_principal_enabled` | 启用/禁用主体 |
| `cis_auth_repository_create_admin_account` | 创建本地管理账号 |
| `cis_auth_repository_set_admin_account_status` | 设置账号正常、禁用或锁定 |
| `cis_auth_repository_set_role_enabled` | 启用/禁用角色 |
| `cis_auth_repository_set_role_permission` | 增加/移除角色权限点 |
| `cis_auth_repository_assign_role` | 新增或恢复主体角色范围分配 |
| `cis_auth_repository_revoke_role` | 撤销指定范围的角色分配 |

输入字符串使用只读视图，Repository 校验长度、空值和内嵌 NUL；SQL 全部使用参数绑定。主体和角色 ID 必须来自服务端数据库记录，不接受客户端自行决定授权身份。

## 3. 身份约束

- 本地管理主体必须使用 `identity_namespace=local`。
- 内部服务主体必须使用 `identity_namespace=service`；该接口不得直接暴露给外部 API，调用方必须是受控服务端初始化/配置流程。
- 企业目录人员使用目录来源隔离的命名空间及稳定 `eidmpUserID`。
- 本地管理账号只能创建在 `principal_type=1` 的主体上；不能为企业目录人员或内部服务创建本地密码账号。
- `password_hash` 参数必须由认证模块生成。Repository 不接收明文密码、不实现密码哈希，也不负责判断哈希算法和参数是否符合安全策略。

## 4. 授权变更语义

- 主体启用状态变化时递增 `authz_version`。
- 创建本地管理账号或其状态发生实际变化时，递增所属主体的 `authz_version`。
- 主体角色分配新增、恢复或撤销时，递增目标主体的 `authz_version`。
- 角色启停或角色权限点关联发生实际变化时，递增所有分配了该角色的主体的 `authz_version`。
- 上述数据变更与授权版本递增在同一调用方事务中完成；后续可信主体句柄应比较该版本，发现变化后刷新授权或使句柄失效。
- 角色分配以主体、角色、范围类型和范围对象作为唯一业务键；重复分配通过更新已有记录恢复启用状态。
- 撤销角色分配采用软禁用，不删除历史关联记录。
- 角色权限关联采用显式增加/移除，不引入隐式继承或拒绝规则。
- 全局范围的对象 ID 必须为空字符串；AS 网络和目录组范围必须提供非空稳定对象 ID。
- Repository 不负责确认 AS 网络或目录组对象是否仍然有效；范围对象存在性和资源归属必须由应用服务/领域 Repository 验证。

## 5. 最后一个全局管理员保护

以下操作可能导致最后一个有效全局管理员失去管理资格，Repository 在执行前进行保护。全局管理员统计同时支持本地管理主体和企业目录人员主体：本地管理主体必须具有正常本地账号；目录人员主体依据主体启用状态计入，目录账号认证与禁用状态由目录认证/同步模块负责。

- 禁用身份主体；
- 禁用或锁定本地管理账号；
- 撤销全局管理员角色分配。

保护流程：

1. 在当前调用方事务中执行 `SELECT ... FOR UPDATE` 锁定内置 `administrator` 角色记录；
2. 判断目标主体当前是否为有效全局管理员；
3. 若目标不是有效全局管理员，则继续执行普通变更；
4. 若目标是有效全局管理员，则统计除目标外仍然有效的全局管理员；
5. 若数量为零，返回 `CIS_ERR_INVALID_STATE`，不执行撤销；
6. 若仍有其他管理员，允许调用方继续执行变更；角色记录锁一直持有到调用方提交或回滚。

锁定同一内置角色记录使多个管理员撤销操作串行化，避免两个并发事务分别看到“另一个管理员仍存在”，随后同时撤销各自目标而导致管理员数量归零。

内置 `administrator` 角色本身禁止停用。该保护不能代替应用服务的权限检查和审计；成功变更必须与成功审计事件在同一事务提交。

## 6. 测试覆盖

`auth_repository_integration` 在 MariaDB 事务中验证：

- 创建本地管理主体和本地管理账号；
- 创建操作员范围角色分配；
- 已授权范围允许签发；
- 禁用管理账号后拒绝；
- 撤销角色分配后拒绝；
- 禁用主体后拒绝；
- 创建唯一全局管理员测试主体；
- 拒绝撤销最后一个全局管理员；
- 拒绝禁用最后一个全局管理员主体；
- 拒绝禁用最后一个全局管理员账号；
- 拒绝停用内置管理员角色；
- 目录人员主体可作为全局管理员，且不能在其为最后一个有效管理员时被禁用。

另有 `auth_repository_concurrency_integration` 使用两个线程、两个数据库事务同时撤销两个全局管理员的角色分配，验证两个操作最多只能一个成功，另一个在取得管理员角色行锁并重新统计后被拒绝。

测试使用事务回滚或显式清理测试数据，不留下测试账号。测试密码哈希是无认证用途的占位值。

## 8. 不透明主体句柄基础实现

新增主体句柄基础对象：

- 公共不透明类型：`include/certservers/auth/principal.h`
- 内部创建/失效/快照接口：`src/auth/principal_internal.h`
- 生命周期实现：`src/auth/principal.c`
- 单元测试：`tests/unit/auth_principal_handle.c`

公共接口只提供引用增加和引用释放；主体 ID、授权版本和失效标记不向普通业务调用方暴露。创建入口只声明在源码内部头文件中，设计上由认证/会话模块在完成认证并读取数据库主体授权版本后调用。句柄使用 C11 原子引用计数和原子失效标记，显式注销或认证撤销时可使所有共享该句柄的调用方观察到失效。

Run #605 的 `auth_principal_handle_smoke` 已通过，并与全部 17 项 CTest、GCC 静态分析和完整构建一起验证：[Run #605](https://github.com/network-76/certservers/actions/runs/48064293188)。本阶段只完成句柄对象及生命周期基础，不代表认证模块已经能够安全地产生句柄。当前仍缺少实际的本地密码认证、目录认证会话、会话持久化/撤销和首次管理员初始化；内部创建函数在这些模块落地前不得由 HTTP/API 适配层调用。统一授权应用接口每次检查时先锁定主体记录并核对当前状态与 `authz_version`，版本不一致时拒绝旧句柄并要求认证/会话模块按策略重新认证。接口要求 READ COMMITTED 可写事务，详细规则见第 33 号文档。

## 9. 统一授权应用接口首版

新增统一授权应用服务：

- 公共接口：`include/certservers/application/authorization.h`
- 实现：`src/application/authorization.c`
- 主体行锁与授权版本校验：`cis_authz_repository_lock_principal()`
- 并发集成测试：`tests/integration/authz_application_integration.c`

`cis_authz_check()` 只接受不透明主体句柄，不再接受调用方传入的主体 ID。执行顺序为：

1. 校验请求参数和主体句柄；
2. 要求事务隔离级别为 READ COMMITTED；
3. 锁定主体数据库记录（`SELECT ... FOR UPDATE`）；
4. 校验主体启用状态和句柄授权版本；
5. 在同一事务中检查账号、角色、权限点、生效时间和对象范围；
6. 返回明确允许/拒绝；主体行锁保持到调用方事务提交或回滚。

数据库事务 API 新增 `CIS_DB_ISOLATION_READ_COMMITTED` 选项和 `cis_db_txn_get_isolation_level()`。普通事务仍使用服务端默认隔离级别；统一授权调用方必须显式开启 READ COMMITTED 可写事务。应用服务不拥有该事务，授权检查成功后必须在同一事务中完成受保护业务操作；授权失败时调用方回滚，不得继续调用业务 Repository。

授权版本当前由 AuthRepository 的主体状态、管理账号状态、主体角色分配、角色启停和角色权限点变更操作维护。版本递增与授权数据修改同事务提交。授权管理写操作若尚未提交，会因主体行锁等待；若先提交，旧句柄会因版本不一致被拒绝。READ COMMITTED 保证授权关联查询不复用事务开始前的 REPEATABLE READ 旧快照。

详细事务语义、调用流程和测试要求见 [统一授权应用服务与事务一致性设计](33-统一授权应用服务与事务一致性设计.md)。

## 10. 管理查询与统一管理写应用服务

新增管理员权限管理查询 Repository：`include/certservers/repository/auth_management.h` / `src/repository/auth_management.c`，覆盖本地管理账号、角色、权限点目录、指定角色的权限点关联、主体角色分配的分页或列表查询。查询结果不包含密码哈希和会话令牌，分页采用稳定主键游标。

新增角色创建和自定义角色名称/说明修改接口。角色代码创建后不可修改；内置角色不可通过自定义角色修改接口更新，内置管理员角色不可停用。

新增统一管理写应用服务：`include/certservers/application/admin_access.h` / `src/application/admin_access.c`。账号创建/状态、主体启停、角色创建/修改/启停、角色权限点增删、主体角色分配/撤销均通过统一操作入口执行。每项操作先检查对应的最小权限点，再执行 Repository 变更，最后在同一 READ COMMITTED 事务追加成功审计事件并提交；审计失败则业务变更一并回滚。

运行时认证服务集合已经装配该管理应用服务。详细操作、权限映射、事务顺序和 HTTP 接入约束见 [管理员权限管理应用服务实现说明](35-管理员权限管理应用服务实现说明.md)。

## 11. 尚未完成

1. 管理端 HTTP API 路由和前端页面尚未接入新的查询 Repository 与管理写应用服务；接入时禁止绕过应用服务直接调用写 Repository。
2. 本次新增的查询、角色管理和应用服务代码尚未执行构建或 MariaDB 集成测试；需在后续完整 CI 阶段统一验证。
3. 管理账号密码重置流程、角色/权限管理操作的细粒度审计失败事件策略仍需结合 HTTP 用例完善。
4. 麒麟 V10 ARM64 / MariaDB 10.3.39 专项兼容验证尚未完成。

因此，本阶段完成的是管理数据访问与事务应用服务，不应将其描述为管理端页面/API 已全部可用。
