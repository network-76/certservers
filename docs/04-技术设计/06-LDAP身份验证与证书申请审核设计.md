# LDAP 身份验证与证书申请审核设计

- 文档编号：TECH-LDAP-006
- 版本：V2.0
- 适用对象：CIS LDAP 身份认证、目录读取、同步和证书申请授权实现

## 1. 职责边界

企业身份目录管理平台（EIDMP）提供人员、用户组、设备、设备组及其关系的权威目录。CIS 负责：
- 验证员工目录账号；
- 读取和镜像目录对象；
- 结合网络授权配置、目录授权证书策略及证书模板处理申请；
- 接收目录变更通知并保持本地目录数据一致。

CIS 不修改 LDAP 人员/设备主数据，不管理企业设备登记，也不创建设备 LDAP 登录账号。

## 2. LDAP 连接和凭据

### 2.1 连接安全

- 使用 LDAPS（通常 636）或 LDAP + StartTLS（通常 389）。
- 必须校验服务器证书链和服务器名称；生产环境不得跳过校验。
- 支持主备 LDAP 地址、连接/读写超时和连接健康检查。
- LDAP Base DN、用户/组/设备/设备组容器 DN、属性映射、服务账号 DN 等均由目录服务对接配置管理，不硬编码具体域名或 DN。

### 2.2 两种 Bind 的职责

```text
CIS
 │
 ├─ 1. 服务账号 Bind（只读）
 │      └─ 搜索人员 DN、组关系、设备及设备组
 │
 └─ 2. 员工本人 Bind（每次身份验证）
        ├─ 先由服务账号按 uid 查到唯一用户 DN
        └─ 再以该用户 DN + 员工输入密码执行 Bind
```

- 服务账号 Bind 用于目录检索，不代表某个员工身份。
- 员工本人 Bind 成功才证明该次登录凭据有效。
- 设备没有独立的 LDAP 用户名/密码认证流程；首期不为设备创建 Bind 账号或注册凭据。
- 用户密码只在本次 Bind 中短暂使用，认证完成后立即清除，不保存、不记录、不进入异步任务。

## 3. 人员登录认证流程

1. 接收登录名和密码，按配置的登录属性（实际目录为 `uid`）搜索用户条目。
2. 搜索结果必须唯一；零条拒绝，多条视为目录数据异常并拒绝。
3. 读取 `eidmpUserID`、`employeeType`、`shadowExpire`、`pwdAccountLockedTime` 等账号属性。
4. 只有账号状态明确为正常（`employeeType=NORMAL`，且未过期、未锁定）才继续验证密码。
5. 使用用户 DN 和输入密码执行 LDAP Bind。
6. Bind 成功后，以 `eidmpUserID` 建立 CIS 内部人员关联；`uid` 仅作为登录名快照。
7. 清除密码缓冲区，签发短时效 CIS 登录会话。LDAP 不可用、状态无法读取、属性冲突或 Bind 失败均拒绝登录。

状态映射：
| LDAP 属性 | 取值 | CIS 判定 |
|---|---|---|
| `employeeType` | `NORMAL` | 正常业务状态候选 |
| `employeeType` | `PENDING_ACTIVE` | 待激活，拒绝 |
| `employeeType` | `DISABLED` | 已停用，拒绝 |
| `employeeType` | `RESIGNED` | 已离职，拒绝 |
| `shadowExpire` | `1` | 过期保护，拒绝 |
| `pwdAccountLockedTime` | 存在 | 账号锁定，拒绝 |

账号属性必须组合判断，不得只检查密码 Bind 是否成功。

## 4. 目录对象与关系读取

### 4.1 人员与用户组

- 人员条目：`ou=Users`，对象类 `inetOrgPerson`，扩展主键 `eidmpUserID`。
- 用户组：`ou=Groups`，对象类 `groupOfNames`，`cn` 为组编码，`description` 为组名称/描述，`member` 保存人员 DN。
- 当前目录未启用 memberof overlay，因此不能假定人员条目含 `memberOf`。CIS 应扫描组对象的 `member` 建立正向成员关系，或按用户 DN 对组对象反向查询。
- 用户组稳定外部标识使用目录源 + 组编码（`cn`）+ 容器类型；显示名称不得作为主键。

### 4.2 设备与设备组

- 设备条目：`ou=Devices`，对象类 `device + eidmpDevice`，稳定标识 `eidmpDeviceUUID`（大写）。
- 设备组：`ou=DeviceGroups`，对象类 `groupOfNames`，`cn` 为组编码，`description` 为组名称/描述，`member` 保存设备 DN。
- 设备人员关联：设备 `eidmpOwnerUserID` 对应人员 `eidmpUserID`；为空表示公共设备或未关联个人。
- 设备有效状态仅 `eidmpDeviceStatus=ACTIVE`；`DISABLED` 和 `SCRAPPED` 不允许自动申请。
- `eidmpMACAddress` 是固定 MAC，`eidmpAuxiliaryMAC` 是最多 10 条辅助 MAC；二者用于设备属性/网络准入，不作为 CIS 登录认证。
- 空设备组可能包含 `cn=admin,<base_dn>` 占位 DN，必须过滤。

## 5. 证书申请中的身份和授权判定

人员登录后，CIS 依据稳定的 `eidmpUserID` 识别申请人，不以 uid 作为永久关联键。

设备证书申请：
1. 申请人从 CIS 同步的设备目录中选择设备，不能任意输入一个 UUID 创建设备对象。
2. 服务端按设备 UUID 查询本地目录镜像，并确认镜像状态/版本可信；必要时向 LDAP 实时复核。
3. 设备状态必须为 ACTIVE。
4. 普通员工仅能为 `eidmpOwnerUserID` 与其 `eidmpUserID` 相同的设备申请。
5. `eidmpOwnerUserID` 为空的公共设备由具备设备管理权限的管理员申请；不匹配的其他员工不得代申请。
6. 解析设备组成员关系并计算设备组对应的 AS 网络。多个组映射同一网络时去重；映射不同网络时判为冲突并停止。
7. 继续执行目录授权证书策略，决定拒绝、自动通过或人工审核。上述各层判定必须分别记录。

人员证书申请按人员所属用户组映射计算可选 AS 网络集合，并由用户选择一个网络。网络授权配置不负责证书类型准入；目录授权证书策略不负责选择 AS 网络。

## 6. 目录同步和事件处理

### 6.1 初始和周期同步

CIS 应通过只读服务账号对 LDAP 执行分页查询，读取：
- 人员条目；
- 用户组及 member 成员关系；
- 受控设备条目；
- 设备组及 member 成员关系。

用户组/设备组成员关系必须由组对象的 member 属性构建，不能依赖 memberOf。

### 6.2 Webhook 增量事件

接收规范定义的事件类型：
- 人员：`user.created`、`user.updated`、`user.status_changed`、`user.resigned`、`user.deleted`；
- 部门：`dept.created`、`dept.updated`、`dept.deleted`；
- 用户组：`group.created`、`group.updated`、`group.deleted`、`group.members_changed`；
- 设备：`device.created`、`device.updated`、`device.status_changed`、`device.deleted`；
- 设备组：`device_group.created`、`device_group.updated`、`device_group.deleted`、`device_group.members_changed`。

事件数据是当前值快照。用户组事件包含 `group_id`、`group_code`、`group_name`、`description`、`status` 和 `member_users`；其中 `group.members_changed` 的 `member_users` 是变更后的全量用户名列表，接收方按 `group_id` 覆写成员关系，并通过用户名关联本地人员记录，以 `eidmpUserID` 建立成员关系。`group_code` 应与 LDAP 用户组 `cn` 对应。设备事件包含 `device_uuid`、固定 `mac_address`、`auxiliary_macs`、`owner_user_id`、`status` 和 `groups`；设备组事件包含 `group_code` 与 `member_device_uuids`。

用户事件本身仍不包含用户组成员关系，必须消费独立的 `group.*` 事件。根据 EIDMP 5.3 规范，`GET /identity-api/v1/sync/full` 导出部门、用户和用户组，可用于建立用户组首次基线；该接口不导出受控设备和设备组，二者首次基线仍从 LDAP 读取。后续用户组成员变化由 `group.*` 事件增量维护，设备组成员变化由 `device_group.*` 事件维护。

### 6.3 事件处理要求

- 先校验 HmacSM3，再执行 SM4-CBC 解密。
- 以 `event_id` 幂等去重，以 `object_type + object_id` 识别对象，以 `object_version` 防止乱序覆盖。
- 事件必须先可靠持久化，再返回成功 ACK。
- 事件触发对象刷新时，优先从 LDAP 获取完整当前对象及关系；载荷字段不足时不得以空值覆盖未包含字段。
- 定期全量对账修复 Webhook 漏投递、乱序、处理失败及本地数据异常；它是用户组和设备组成员关系同步的可靠性兜底，而非用户组成员变更的主要来源。
- 上游删除/停用标记为本地软删除/停用，保留被申请、证书及审计引用的历史记录。

## 7. 目录变化对申请和证书的影响

- 新申请按最新可确认的目录状态、人员设备关系及组成员关系判断。
- 签发前重新核验账号/设备状态和必要授权；关键目录服务不可用或数据过期时不得自动签发。
- 用户离职、设备停用/报废、设备 owner 变化等事件阻止后续新申请。
- 设备关联人员变更且存在相关证书时，生成带原因的吊销申请，由管理员/获授权操作员按权限核实执行；不得仅凭 Webhook 自动吊销。
- LDAP 属性变化不得静默修改已签发证书；需要更新证书时重新申请。

## 8. 审计和安全要求

记录目录源、稳定对象标识、登录名/设备 UUID 快照、账号/设备状态、组别、网络授权结果、策略版本、模板版本、事件 ID/版本、审批和签发结果。不得记录用户密码、服务绑定密码、Webhook AppSecret、私钥或 P12 密码。

## 9. 验收场景

- 用户名搜索结果唯一、账号正常且本人 Bind 成功才登录。
- 不存在、禁用、离职、待激活、锁定、过期账号均不能登录。
- memberOf 缺失不影响用户组成员关系正确读取。
- 设备 owner 与员工 eidmpUserID 匹配时允许该员工发起；owner 为空只允许设备管理员申请；其他员工申请被拒绝。
- 设备状态非 ACTIVE、目录关键字段缺失或设备组网络冲突时，不自动申请/签发。
- Webhook 重复/乱序、组成员变化漏事件和 LDAP 临时不可用场景均符合失败关闭与周期校准要求。
