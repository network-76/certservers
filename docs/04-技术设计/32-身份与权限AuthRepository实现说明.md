# 身份与权限 AuthRepository 实现说明

- 文档编号：TECH-AUTHZ-004
- 版本：V1.0
- 状态：首批管理 Repository 已实现；Debian 13 CI 验证中
- 关联文档：[统一身份主体与权限检查接口设计](29-统一身份主体与权限检查接口设计.md)、[管理账号、角色与权限数据模型设计](30-管理账号角色与权限数据模型设计.md)、[身份与权限 Repository 首期实现说明](31-身份与权限Repository首期实现说明.md)

## 1. 实现文件

- 公共接口：`include/certservers/repository/auth.h`
- 实现文件：`src/repository/auth.c`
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
- 角色分配以主体、角色、范围类型和范围对象作为唯一业务键；重复分配通过更新已有记录恢复启用状态。
- 撤销角色分配采用软禁用，不删除历史关联记录。
- 角色权限关联采用显式增加/移除，不引入隐式继承或拒绝规则。
- 全局范围的对象 ID 必须为空字符串；AS 网络和目录组范围必须提供非空稳定对象 ID。
- Repository 不负责确认 AS 网络或目录组对象是否仍然有效；范围对象存在性和资源归属必须由应用服务/领域 Repository 验证。

## 5. 最后一个全局管理员保护

以下操作可能导致最后一个有效全局管理员失去管理资格，Repository 在执行前进行保护：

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
- 拒绝停用内置管理员角色。

测试使用事务回滚清理数据，不留下测试账号。测试密码哈希是无认证用途的占位值。

## 7. 尚未完成

本轮不是完整的管理端身份权限子系统，仍需继续实现：

1. 主体、管理账号、角色、权限点和角色分配的列表/详情查询接口；
2. 管理员首次初始化流程和密码认证；
3. 可信主体句柄 `cis_auth_principal_t`；
4. 统一授权应用接口 `cis_authz_check()`；
5. 将审计查询应用服务接入统一授权；
6. 将每项授权变更与审计事件写入同一事务；
7. 对最后一个全局管理员保护增加双连接并发竞争集成测试；
8. 麒麟 V10 ARM64 / MariaDB 10.3.39 专项兼容验证。

在上述项目完成前，不应把 Repository 管理接口直接暴露为 HTTP API，也不应认为管理端认证和授权已经完成。
