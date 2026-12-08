# 网络授权数据模型与 Repository 设计

- 文档编号：TECH-DB-006
- 版本：V1.0
- 状态：首批迁移文件与 NetworkAuthorizationRepository 已通过 Debian CI，待 MariaDB 10.3.39 验收
- 关联文档：[CIS 核心数据库实体模型设计](24-CIS核心数据库实体模型设计.md)、[数据库结构迁移机制设计](23-数据库结构迁移机制设计.md)

## 1. 业务边界

网络授权配置回答一个问题：某个人员目录组或设备目录组允许申请哪个 AS 网络。

它不决定该组能否申请哪一种证书，也不决定自动审批还是人工审核。后两项由目录授权证书策略负责。

目录组由 LDAP/企业目录提供。CIS 只保存目录来源、外部对象标识和必要查询快照，不在 CIS 中创建或维护企业人员组、设备组的权威成员关系。

## 2. 表结构

### 2.1 cis_directory_source：目录服务来源

| 字段 | 类型 | 约束/说明 |
|---|---|---|
| id | BIGINT UNSIGNED | 主键，自增 |
| source_code | VARCHAR(64) | 唯一；稳定的内部来源编码 |
| display_name | VARCHAR(128) | 页面显示名称 |
| source_type | TINYINT UNSIGNED | 1=LDAP |
| endpoint | VARCHAR(255) | LDAP 服务端地址 |
| base_dn | VARCHAR(1024) | 搜索基准 DN |
| bind_identity | VARCHAR(255) | 绑定身份标识，可空 |
| credential_ref | VARCHAR(255) | 外部受保护凭据引用，不保存明文密码 |
| external_id_attribute | VARCHAR(64) | 稳定对象标识属性，AD 建议 objectGUID，OpenLDAP 建议 entryUUID |
| tls_mode | TINYINT UNSIGNED | 1=LDAPS，2=StartTLS；不允许生产明文绑定 |
| tls_ca_ref | VARCHAR(255) | 服务端证书信任配置引用，可空 |
| tls_verify_peer | TINYINT UNSIGNED | 默认 1，必须验证服务端证书 |
| connect_timeout_ms | INT UNSIGNED | 连接超时 |
| read_timeout_ms | INT UNSIGNED | 查询超时 |
| enabled | TINYINT UNSIGNED | 1=启用，0=停用 |
| created_at | DATETIME(6) | 创建时间，UTC |
| updated_at | DATETIME(6) | 更新时间，UTC |

索引：主键 id；唯一索引 uk_source_code(source_code)；普通索引 idx_source_enabled(enabled)。

说明：目录连接密码、证书私钥等秘密不写入此表。credential_ref 指向后续统一凭据保护机制。

### 2.2 cis_directory_group_ref：目录组引用

| 字段 | 类型 | 约束/说明 |
|---|---|---|
| id | BIGINT UNSIGNED | 主键，自增 |
| source_id | BIGINT UNSIGNED | 外键，引用 cis_directory_source.id |
| external_object_id | VARCHAR(255) | 目录侧稳定对象标识，使用来源配置的 objectGUID/entryUUID，不使用 DN 或显示名称作为主键 |
| group_kind | TINYINT UNSIGNED | 1=人员组，2=设备组 |
| display_name | VARCHAR(255) | 目录组显示名称 |
| distinguished_name | VARCHAR(1024) | LDAP DN，可空 |
| sync_state | TINYINT UNSIGNED | 1=正常，2=待同步，3=同步失败 |
| is_active | TINYINT UNSIGNED | 1=有效，0=目录侧已停用/删除 |
| last_synced_at | DATETIME(6) | 最近同步时间，UTC，可空 |
| created_at | DATETIME(6) | 创建时间，UTC |
| updated_at | DATETIME(6) | 更新时间，UTC |

索引与约束：

- 唯一索引 uk_directory_group_external(source_id, group_kind, external_object_id)。
- 普通索引 idx_directory_group_name(source_id, group_kind, display_name)。
- 外键 fk_directory_group_source(source_id) 引用目录来源；删除目录来源采用 RESTRICT，不级联删除历史引用。
- group_kind 由应用层校验，只允许 1 或 2。

同一目录中的人员组和设备组必须使用不同 group_kind，即使外部对象标识相同，也不能被混为一个授权对象。

### 2.3 cis_as_network：AS 网络

| 字段 | 类型 | 约束/说明 |
|---|---|---|
| id | BIGINT UNSIGNED | 主键，自增 |
| network_code | VARCHAR(64) | 唯一、稳定的内部网络编码，不随显示名称变化 |
| network_name | VARCHAR(128) | AS 网络名称/显示名称 |
| description | VARCHAR(512) | 说明，可空 |
| enabled | TINYINT UNSIGNED | 1=启用，0=停用 |
| created_at | DATETIME(6) | 创建时间，UTC |
| updated_at | DATETIME(6) | 更新时间，UTC |

索引：主键 id；唯一索引 uk_as_network_code(network_code)；普通索引 idx_as_network_enabled(enabled)。

停用网络不物理删除。已被证书、策略或历史授权引用的网络必须保留。

### 2.4 cis_network_group_authorization：目录组网络授权

| 字段 | 类型 | 约束/说明 |
|---|---|---|
| id | BIGINT UNSIGNED | 主键，自增 |
| directory_group_id | BIGINT UNSIGNED | 外键，引用 cis_directory_group_ref.id |
| as_network_id | BIGINT UNSIGNED | 外键，引用 cis_as_network.id |
| enabled | TINYINT UNSIGNED | 1=授权有效，0=授权停用 |
| created_at | DATETIME(6) | 创建时间，UTC |
| updated_at | DATETIME(6) | 更新时间，UTC |

索引与约束：

- 唯一索引 uk_group_as_network(directory_group_id, as_network_id)，防止重复授权。
- 普通索引 idx_network_group_as_network(as_network_id)。
- 外键分别引用目录组和 AS 网络，删除采用 RESTRICT。
- 目录组必须处于有效状态，AS 网络必须启用，才可新增有效授权；应用层负责业务校验。

一个目录组可授权多个 AS 网络；一个 AS 网络也可被多个目录组使用。人员组和设备组共享授权关系表，但通过 directory_group_id 引用的 group_kind 明确区分。

## 3. 授权判定规则

给定申请主体的目录组集合和目标 AS 网络：

1. 确认目录来源已启用，目录对象同步状态正常。
2. 确认目录组有效。
3. 按目录组 ID 查询 enabled=1 且目标 AS 网络 enabled=1 的授权关系。
4. 至少存在一条匹配关系，才允许进入后续证书策略判断。
5. 网络授权通过不代表证书申请一定通过；仍需继续检查目录授权证书策略、证书模板和申请审批规则。

若人员和设备分别属于不同目录组，应按申请场景明确选择授权主体，不能把人员组授权自动继承给关联设备组，反之亦然。

## 4. Repository 接口建议

首期提供以下用例，不把 SQL 或数据库句柄暴露到业务层：

- create_as_network：创建 AS 网络。
- update_as_network：更新名称、说明和启用状态。
- get_as_network：按内部 ID 查询。
- list_as_networks：分页查询网络列表。
- set_group_network_authorization：启用或创建目录组到 AS 网络的授权。
- disable_group_network_authorization：停用授权，不物理删除。
- list_group_network_authorizations：查询目录组可使用的 AS 网络。
- is_group_authorized_for_network：执行单组授权判定。

Repository 借用应用用例提供的事务，不自行 begin/commit。多个授权变更与审计事件写入必须在同一数据库事务内完成。

## 5. 并发和一致性要求

- 网络编码唯一冲突映射为 CIS_ERR_CONFLICT。
- 同一目录组与 AS 网络的重复授权由唯一索引兜底，Repository 将其转换为幂等成功或明确冲突，不能产生重复记录。
- 目录同步只更新目录引用表，不覆盖网络授权表；目录组失效时授权判定自动失败，但历史授权记录保留。
- 停用 AS 网络时不删除已有授权关系；重新启用网络后是否恢复授权，由 enabled 状态和管理员操作共同决定。
- 外键约束负责阻止被引用对象被误删除，业务层负责状态校验。
- 列表查询必须有稳定排序，分页排序至少包含主键，避免翻页重复或遗漏。

## 6. 当前实现状态

已实现 NetworkAuthorizationRepository，并纳入 cis_repository 静态库。当前接口包括：

- 创建 AS 网络，唯一编码冲突映射为 CIS_ERR_CONFLICT；
- 更新 AS 网络启用状态；
- 分页列出 AS 网络；
- 设置/停用目录组到 AS 网络的授权；
- 判定目录组是否可使用指定 AS 网络。

授权判定同时检查目录来源启用、目录组有效且同步状态正常、授权关系启用、AS 网络启用。目录来源或目录组失效时，授权立即判定为不允许，但不删除历史授权记录。

Debian 13 CI 的 Run #431 已通过 10 项 CTest，其中真实 MariaDB 集成测试覆盖网络创建、重复编码冲突、组授权启停、目录来源停用约束、网络启停和列表查询。该验证使用 CI 当前 MariaDB 服务端，不代表已完成 MariaDB 10.3.39 兼容验收。

网络授权 Repository 本身仍只负责数据访问，不直接写审计。新增应用服务 `include/certservers/application/network_authorization.h` / `src/application/network_authorization.c`，由用例层拥有事务并协调业务与审计。首版已覆盖创建 AS 网络、启用/停用 AS 网络，以及目录组到 AS 网络授权的启用/停用：业务 Repository 写入与成功审计事件在同一事务提交；审计校验或写入失败时回滚业务变更。组网络授权审计对象使用 `network_group_authorization`，对象 ID 使用 `目录组ID:AS网络ID` 组合标识。目录来源管理等写操作也应通过应用服务统一接入，禁止管理接口绕过审计用例层。

目录组快照同步已由 DirectoryRepository 首版实现，采用完整快照、单事务替换策略，具体接口、同步失败关闭和测试边界见[目录数据同步 Repository 设计与实现](26-目录数据同步Repository设计与实现.md)。目录服务访问本身仍由后续目录适配器和同步任务实现，不属于 Repository 职责。

## 7. 正式迁移前的检查项

1. 确认目录侧 external_object_id 的实际来源和稳定性；若 LDAP 对象使用 entryUUID/objectGUID，应保存原始值及来源类型。
2. 确认 AS 网络编码与显示名称的业务定义。
3. 确认目录同步失效时，是否立即将相关组标记为无效；首期建议同步状态非正常时拒绝新申请授权判定。
4. 完成审计事件表字段设计，并明确网络授权增删改必须写入哪些审计字段。
5. 完成 MariaDB 10.3.39 建表和外键兼容验证后，再生成正式迁移文件。

首批四个迁移文件已创建：目录来源、目录组引用、AS 网络、目录组网络授权。它们已通过 Debian 13 CI 的真实 MariaDB 建表和外键验证；但 CI 服务端版本不是目标 MariaDB 10.3.39，因此仍需在 MariaDB 10.3.39 上完成兼容验证后，才能视为首期正式数据库结构基线。
