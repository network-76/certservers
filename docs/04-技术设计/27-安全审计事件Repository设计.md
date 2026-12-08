# 安全审计事件 Repository 设计

- 文档编号：TECH-DB-008
- 版本：V1.0
- 状态：追加接口及网络授权应用服务事务联动已实现，Debian 13 CI 验证中；其他业务模块接入与 MariaDB 10.3.39 验证待完成
- 关联文档：[数据库访问公共接口设计](20-数据库访问公共接口设计.md)、[网络授权数据模型与 Repository 设计](25-网络授权数据模型与Repository设计.md)、[目录数据同步 Repository 设计与实现](26-目录数据同步Repository设计与实现.md)

## 1. 目标与边界

安全审计用于记录管理操作、身份与授权变更、证书生命周期操作、密码服务管理操作及关键系统事件，为追溯、责任认定和安全检查提供依据。

本阶段只实现**追加写入**能力，不实现审计查询、筛选、导出、归档或防篡改外部存证。审计查询应在后续独立设计，避免写入 Repository 同时承担复杂查询职责。

审计事件不是普通应用日志。事件应表达“谁在何时对什么对象执行了什么操作，结果如何”，不保存完整请求体、密码、私钥、令牌或不必要的个人信息。

## 2. 数据模型

新增表：`cis_audit_event`。

| 字段 | 类型建议 | 说明 |
|---|---|---|
| id | BIGINT UNSIGNED | 自增事件 ID，仅用于排序和定位 |
| occurred_at | DATETIME(6) | 事件发生时间，UTC |
| actor_type | TINYINT UNSIGNED | 操作者类型：用户、系统任务、内部服务 |
| actor_id | VARCHAR(128) | 操作者稳定标识；系统任务可使用受控服务标识 |
| action_code | VARCHAR(96) | 稳定动作代码，如 `directory.source.update` |
| object_type | VARCHAR(64) | 目标对象类型，如 `directory_source` |
| object_id | VARCHAR(128) | 目标对象稳定标识；无单一对象时允许 NULL |
| result_code | TINYINT UNSIGNED | 成功、失败、拒绝等受控结果枚举 |
| source_address | VARCHAR(64) | 请求来源 IP；系统任务可为 NULL |
| request_id | VARCHAR(64) | 单次请求标识，可为空 |
| correlation_id | VARCHAR(64) | 跨模块关联标识，可为空 |
| metadata | TEXT | 受控 JSON 元数据，最大 16 KiB；不得放入秘密或完整请求 |

使用 MariaDB 10.3.39 可用的 InnoDB、utf8mb4、DATETIME(6)、TEXT 和普通索引，不依赖 JSON 专用列、CHECK 约束或新版本数据库特性。metadata 虽以 TEXT 保存，应用接口契约要求内容为合法 JSON 对象；字段白名单由各业务调用点约束，Repository 不负责收集任意请求字段。

建议索引：
- `(occurred_at, id)`：时间顺序扫描；
- `(actor_type, actor_id, occurred_at)`：按操作者追溯；
- `(object_type, object_id, occurred_at)`：按对象追溯；
- `(action_code, occurred_at)`：按操作类型筛选。

## 3. 事件枚举与字段契约

### 3.1 操作者类型

- `1`：登录用户（管理员、操作员、审计员等）。
- `2`：系统任务（定时同步、清理任务等）。
- `3`：内部服务（明确的服务身份，不得使用任意客户端自报名称）。

actor_id 是稳定身份标识，不使用显示名称作为唯一身份。对于尚未认证的请求，是否记录匿名主体由上层安全事件入口决定；不得伪造用户 ID。

### 3.2 结果类型

- `1`：成功。
- `2`：业务失败。
- `3`：权限拒绝。

结果码表示被审计操作的业务结果，不是 Repository 写入状态。审计插入失败必须作为独立的基础设施错误向调用方返回或进入可靠告警路径，不能伪装成业务操作失败/成功。

### 3.3 时间和关联标识

调用方传入 UTC Unix 毫秒时间，DB 适配层按统一规则写入 UTC DATETIME(6)。request_id 和 correlation_id 用于关联网关请求、业务用例与后台任务，不允许用它们承载秘密信息。

### 3.4 metadata

metadata 必须是 JSON 对象，最大 16 KiB。仅允许与审计目的直接相关的字段，例如变更前后状态摘要、策略代码、数量、失败原因分类。不得记录：
- 用户密码、目录绑定密码、访问令牌、会话凭据；
- 私钥、密钥材料、P12 密码、完整 CSR；
- 完整 HTTP 请求/响应体；
- 不必要的个人属性或完整目录对象。

对证书等敏感对象，应记录证书 ID、序列号或受控指纹，不复制私钥及不必要的证书主体属性。

## 4. 事务与失败审计规则

### 4.1 成功的业务变更

凡是成功后必须有审计记录的管理变更，业务数据写入与成功审计事件必须由同一个用例层数据库事务完成：

1. 用例层开启事务；
2. Repository 执行业务写入；
3. AuditRepository 追加成功事件；
4. 用例层提交事务。

这样可保证业务变更与成功审计记录同时提交或同时回滚。Repository 均借用调用方事务，不自行提交。

### 4.2 业务失败、权限拒绝

失败事件不能依赖已经回滚的业务事务，否则审计事件也会被回滚。推荐用例层按以下顺序处理：

1. 业务事务失败后先回滚并销毁；
2. 若需要记录失败/拒绝，开启独立审计事务；
3. 追加失败或拒绝事件并提交；
4. 审计事务失败时触发受控告警/可靠补偿，不得覆盖原始业务错误。

权限拒绝发生在业务写入前，也应由用例层在独立审计事务中记录。失败事件的写入策略不能通过在业务事务中“先写审计再回滚”实现。

### 4.3 事务边界

数据库事务内只写 CIS 数据库，不跨 LDAP、邮件、密码设备、文件系统或其他外部副作用。外部系统访问的成功/失败事件由用例层在外部调用结束后，通过独立事务记录；不得假设数据库事务能够回滚外部动作。

提交返回 `CIS_ERR_OUTCOME_UNKNOWN` 时，调用方不得盲目重试业务变更或审计追加。应通过 request_id、业务对象状态和后续审计核查进行人工/自动化对账；本阶段不承诺 exactly-once 审计。

## 5. Repository 接口基线

公共头文件为 `include/certservers/repository/audit.h`，实现文件为 `src/repository/audit.c`。首版已加入 `cis_repository` 静态库。

首期只提供：
- `cis_audit_append_event(txn, event, out_event_id, error)`：在调用方事务中追加一条事件。

事件输入结构包含 occurred_at_utc_ms、actor_type、actor_id、action_code、object_type、object_id、result_code、source_address、request_id、correlation_id 和 metadata_json。可选字符串以 NULL 视图表示 SQL NULL；必填字段执行长度、空值和内嵌 NUL 校验。metadata_json 由 Repository 校验为合法 JSON 对象，限制最大 16 KiB 和嵌套深度 32。

接口不提供 UPDATE、DELETE 或任意 SQL。审计事件追加成功后不可由业务 API 修改或删除。

## 6. 不可变性与权限控制

- Repository 不提供修改、删除接口；数据库迁移不建立级联删除关系。
- 生产数据库账号应遵循最小权限：业务账号只获得审计表 INSERT 与必要 SELECT 权限，不授予 UPDATE、DELETE、DROP。
- 审计表结构迁移由独立部署/迁移身份执行；不能依赖应用运行账号修改表结构。
- 管理员界面不提供编辑或删除审计事件的能力。
- 追加式表不等于绝对防篡改。数据库高权限主体仍可能修改底层数据；异机归档、签名链/哈希链、WORM 存储和完整性验证属于后续安全增强，不能在首期宣称已实现。

## 7. 测试要求

当前集成测试已覆盖：
- 追加成功事件并验证所有字段；
- 可选字段为 NULL；
- 非法枚举、空必填字段、超长字段、超长 metadata 被拒绝；
- 业务写入与审计写入同事务提交后同时存在；
- 业务事务回滚时业务写入和同事务成功审计同时不存在；
- 独立事务可在业务事务回滚后追加失败事件；
- 多条事件按时间与 ID 可稳定排序；
- 重复调用是追加两条事件，不隐式覆盖旧事件。

目录来源启用/停用已通过应用服务接入审计：`cis_directory_service_set_source_enabled()` 在同一事务中调用 DirectoryRepository 的来源状态更新，并追加 `directory.source.enable` / `directory.source.disable` 事件。审计追加失败时来源状态变更回滚；回滚结果无法确认时返回 `CIS_ERR_OUTCOME_UNKNOWN`。目录来源配置 CRUD、连接测试和同步任务的审计接入仍需逐项实现。

## 8. 暂不纳入首期

- 审计查询、分页、条件筛选和导出；
- 异机归档、哈希链/签名链及防篡改证明；
- 审计保留期限和自动归档/清理策略；
- 对外部系统审计事件的可靠消息队列与补偿机制；
- 审计事件与业务事件的统一事件总线。

这些能力应在基础追加写入和事务集成验证完成后再规划。
