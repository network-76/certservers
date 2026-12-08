# 企业身份目录管理平台——设备端 LDAP 客户端开发设计规范

**文档版本：** V1.2  
**所属平台：** 企业身份目录管理平台 (EIDMP)  
**所属模块：** 外部接入规范 / 设备端 LDAP 客户端  
**文档类型：** 技术设计与集成规范  
**适用对象：** 网络设备（无线控制器 AC、网络网关、VPN、防火墙等）及第三方接入系统客户端研发团队  
**协议标准：** LDAPv3 (RFC 4511), LDAPS / StartTLS (RFC 4513), Paged Results Extension (RFC 2696)

---

## 1. 概述与目标

本设计规范旨在指导外部硬件设备（如无线控制器 AC、网络认证网关等）或第三方业务系统，如何作为标准 **LDAP 客户端** 接入企业身份目录管理平台（EIDMP）。设备通过标准 LDAPv3 协议与平台 OpenLDAP 服务对接，实现用户身份检索、用户信息属性读取、部门/用户组从属关系核验，以及**受控设备（`ou=Devices`）与设备组（`ou=DeviceGroups`）的准入查询与全量校准**。

LDAP 查询侧只负责**按需检索与周期校准**，平台不会向 LDAP 客户端推送目录变更通知。用户组的实时增量由业务联动侧独立提供：`group.created` / `group.updated` / `group.deleted` / `group.members_changed` 事件，按订阅关系写时扇出给已登记的业务联动应用，详见 [5.3-业务联动系统接收身份变更推送开发规范](5.3-企业身份目录管理平台——业务联动系统接收身份变更推送开发规范.md) §3.3 / §4.4。两类接入对象不要混用。

为了降低不同类型设备的接入门槛，平台提供 **C 语言轻量 SDK (`libeidmp-ldap`)**：面向无线控制器 AC、网络硬件网关、FreeRADIUS 插件等资源敏感型嵌入式设备，提供极低内存与体积占用、无独立 Runtime 的纯 C 静态库/动态库，并随附独立诊断 CLI (`eidmp-ldap-client`)。

现场连通性与准入检索诊断由两个入口承担：SDK 随附的 `eidmp-ldap-client` CLI（命令见 [client-c README](../../src/client-c/README.md) §3），以及平台 Web 管理控制台的 LDAP 调试器（`POST /devops/debugger/run`）。平台**不提供** Go 语言 `identity-cli ldap` 诊断子命令；`identity-cli` 仅用于部署期初始化（`-cmd=init-dit` / `sync-ldap` / `ldap-tls-init` 等）。

---

## 2. 客户端必填配置参数规范

为保证客户端能够正确与 LDAP 服务建立安全会话，设备必须在本地管理后台（Web/CLI）提供以下配置项供管理员填写：

### 2.1 基础网络与加密参数

| 参数名称 | 配置字段标识 | 数据类型 | 必填 | 默认推荐值 | 说明 |
|---|---|---|---|---|---|
| **服务 IP / 域名** | `ldap_host` | String | **是** | `192.168.1.10` | EIDMP 平台 LDAP 服务端地址 |
| **服务端口** | `ldap_port` | Integer | **是** | `389` (或 `636`) | 纯明文/StartTLS 默认 `389`；LDAPS 默认 `636` |
| **加密传输模式** | `encryption_mode` | Enum | **是** | `StartTLS` | 可选：`None` (明文)、`StartTLS` (端口389升级TLS)、`LDAPS` (端口636原生TLS) |
| **CA 根证书** | `ca_cert` | Text/File | **是**（严格校验） | - | 平台使用自签 CA，开启证书校验时必须导入根 CA 证书。从平台公开 HTTPS 地址（§3.2）下载 `.crt` 后导入；**该字段只接收证书文件/PEM 内容，不接受 URL**；只导入 CA 根证书，不导入服务端叶子证书 |
| **跳过证书校验** | `insecure_skip_verify` | Boolean | 否 | `false` | 生产设备**禁止**置 `true`；仅现场排障可临时开启 |

> [!TIP]
> **内网/专网环境配置建议**：  
> 即使处于企业内网/专网，生产设备也应保持证书校验开启：从【目录服务 → TLS 与证书】的公开地址下载平台 CA 根证书，导入设备 `ca_cert` 字段（§3.2）。CA 长期不变，只需导入一次；叶子证书轮换、SAN 变更均无需设备重装证书。
> 设备 LDAP 配置页上的「验证服务器证书」取消勾选、「允许自签名证书 / Skip CA Verification」勾选，以及 C SDK CLI 的 `-k` 开关，**都只用于现场排障**，不得写入生产配置。

### 2.2 身份认证凭据（服务账号）

> [!IMPORTANT]
> **安全红线**：设备客户端严禁使用高权限管理员账号（如 `cn=admin,dc=...`），必须由平台管理员在【接入管理】预先分配**专属只读服务账号 (Service Account)**。

| 参数名称 | 配置字段标识 | 数据类型 | 必填 | 示例值 | 说明 |
|---|---|---|---|---|---|
| **绑定账号 (Bind DN)** | `bind_dn` | String | **是** | `cn=ac_01,ou=ServiceAccounts,dc=eidmp,dc=com` | 由【接入管理】分配并可从「接入安全凭据」弹窗复制；RDN 为 `cn=<设备类型>_<客户端名称>`，条目 objectClass 为 `organizationalRole + simpleSecurityObject`，**不使用 `uid=`** |
| **绑定密钥/密码** | `bind_password` | String | **是** | `******` | 服务账号凭据。**本地配置必须加密落盘，内存防明文泄露** |

### 2.3 目录检索参数

| 参数名称 | 配置字段标识 | 数据类型 | 必填 | 默认推荐值 | 说明 |
|---|---|---|---|---|---|
| **搜索基准 (Base DN)** | `base_dn` | String | **是** | `ou=Users,dc=eidmp,dc=com` | 查询的根路径；全域查询可用根节点 `dc=eidmp,dc=com` |
| **搜索范围 (Scope)** | `search_scope` | Enum | **是** | `Subtree` | `Base` (仅当前节点)、`OneLevel` (仅直接子级)、`Subtree` (递归所有子树) |
| **用户对象类** | `user_object_class` | String | 否 | `inetOrgPerson` | 用户条目的 ObjectClass；平台实际写入 `inetOrgPerson + shadowAccount` 及已发布的自定义 AUXILIARY 类 |
| **用户标识属性** | `user_id_attr` | String | **是** | `uid` | 设备匹配用户名时对应的 LDAP 属性键（如 `uid` 或 `sAMAccountName`） |
| **用户搜索过滤规则** | `user_search_filter` | String | 否 | `(&(objectClass=inetOrgPerson)(uid=%s))` | 单个用户查询模板，`%s` 动态替换为用户输入的用户名；替换前必须按 RFC 4515 转义 `( ) * \` |

> [!NOTE]
> 上表是设备本地应提供的配置项。官方 C SDK 在单用户检索中把对象类、`uid` 匹配与 `Subtree` 范围固化在检索实现中，只暴露 `base_dn`；分页检索接口另可传入自定义 `filter` 与 `page_size`。需要更细粒度配置的设备需自行扩展 `eidmp_search.c`。

### 2.4 性能与容错参数

| 参数名称 | 配置字段标识 | 数据类型 | 必填 | 默认推荐值 | 说明 |
|---|---|---|---|---|---|
| **网络超时 (秒)** | `timeout_seconds` | Integer | 否 | `5` | 连接建立及单次请求超时阈值（建议 3~5 秒）；C SDK 的连接与单用户检索均取该值，心跳探测固定 2 秒 |
| **分页大小 (Page Size)** | `page_size` | Integer | 否 | `200` | 全量同步时的单页条目数；C SDK `eidmp_ldap_search_paged()` 默认 `200`，随附 CLI `--paged` 使用 `50` |
| **连接保活时间** | `idle_timeout` | Integer | 否 | `60` | 连接池中空闲 TCP 连接保持秒数；官方 C SDK 未实现连接池，该字段属于设备侧规范 |

---

## 3. 服务端证书体系与签名算法规范

EIDMP 平台对 LDAP 服务端传输加密（LDAPS/StartTLS）定义**单一算法轨 + 两级证书链**；证书资产生成、状态、指纹与分发统一归【目录服务】模块，详见《1.3.1-目录服务TLS证书生命周期设计》。

### 3.1 证书签名算法与证书链

| 对象 | 算法 | 有效期 | 说明 |
|---|---|---|---|
| 传输层 CA 根证书 | **ECDSA P-521 + SHA-256**（`ecdsa-with-SHA256`，OID `1.2.840.10045.4.3.2`） | 10 年 | 全平台唯一信任锚，长期不变；设备只需导入这一份 |
| 服务端叶子证书 | **ECDSA P-256 + SHA-256**，`extendedKeyUsage=serverAuth`，SAN 含平台 LDAP 对外地址 | 365 天 | 由上述 CA 签发，到期自动轮换；设备无感 |

> [!IMPORTANT]
> - **算法轨固定**：`slapd` 以 `--with-tls=openssl` 编译、设备端 C SDK 亦使用标准 OpenSSL，标准 TLS 握手无法使用 SM2 签发的证书（需 TLCP 全栈：Tongsuo/GmSSL + 设备端国密栈）。因此传输层证书与平台全局安全模式 `security.crypto_suite` **解耦**，不提供国密/国际双轨切换；国密仍用于业务数据加密与签名，不受影响。若确需国密传输层，按 TLCP 全栈独立立项。
> - **证书格式**：标准 X.509 v3、PEM（`-----BEGIN CERTIFICATE-----`）；CA 根证书只有公钥，可对外公开分发。
> - **禁止捷径**：生产中不得把一张自签证书同时作为 CA 与服务端证书，否则轮换叶子证书会导致全部设备重装证书。

### 3.2 证书交付设计（目录服务单一权威来源）

- **唯一权威来源**：Web 管理控制台 →【目录服务】→「TLS 与证书」卡片，展示 CA 指纹、公开下载 URL、有效期与状态、TLS 模式、`tls_server_name`、SAN 与历史证书版本。该卡片同时是唯一写入入口：`PUT /directory/tls/sans` 用于变更对外服务 IP，保存后由平台重签叶子证书并热生效。
- **唯一分发通道**：固定公开 HTTPS 地址 `https://<平台域名>/eidmp/ca.crt`，与管理控制台同域同证书、免鉴权，由 Nginx 静态托管唯一权威 CA 文件。CA 根证书只有公钥、属公开文档，**下载不需要二次验密或任何权限**；HTTPS 用于保证下载内容未被替换，指纹供带外核对。
- **接入页只读指引**：【接入管理 → LDAP 客户端】顶部以只读文本展示该 URL（可点即下载 + 复制按钮）、SHA-256 指纹、TLS 模式与 `tls_server_name`，并提供「测试连接」按钮（复用 Web LDAP 调试器）；**不提供【下载 CA 证书】按钮**，也不再由接入模块生成、导出证书或提供下载接口。「接入安全凭据」弹窗只展示标识 / Bind DN / 密钥。
- **URL 的使用者是管理员或自动化脚本**：可贴入工单交付给网络工程师、在设备侧运维终端 `wget`、写入 Ansible/装机脚本；URL 固定不变，CA 轮换后文档与脚本不失效。
- **设备端边界**：设备 `ca_cert` 字段接收 `.crt` 文件或 PEM 内容（§2.1），**不接受 URL**。由管理员或脚本下载 `.crt` 后上传/拷贝至设备 `ca_cert`，完成信任锚点建立；把 URL 填进设备配置会导致校验失败。公开地址中的 `/eidmp/ca.crt` 是 **HTTPS 路径**，不是设备本地文件路径；平台侧权威文件为 `/var/lib/eidmp/certs/ldap/ldap-ca.crt`，安装副本为 `/etc/openldap/certs/ldap-ca.crt`，本规范示例的 `-c` / `ca_cert_path` 均指后者。设备上的实际存放路径由部署时决定。
- **设备只需导入一次**：CA 不变的前提下，服务端叶子证书轮换、SAN 扩充、新增客户端均不需要设备重装证书。
- **严格校验无回退**：平台 CA 为自签根证书，不在操作系统信任库内；生产设备的 `insecure_skip_verify` 必须保持 `false` 并导入 CA。C SDK 在严格校验且未配置 `ca_cert_path` 时直接返回 TLS 错误，不回退到弱校验。

---

## 4. 目录树结构 (DIT) 与属性模型约定

平台目录服务采用分层标准结构设计，客户端查询时需对齐以下路径及字段定义：

```text
dc=eidmp,dc=com (根目录)
├── ou=Users (用户容器)
│   ├── uid=zhangsan,ou=Users,dc=eidmp,dc=com
│   └── uid=lisi,ou=Users,dc=eidmp,dc=com
├── ou=Departments (部门架构容器，RDN 为部门编码)
│   └── ou=DEV_DEPT,ou=Departments,dc=eidmp,dc=com
├── ou=Groups (用户组容器，groupOfNames + member)
│   └── cn=DEV_GRP,ou=Groups,dc=eidmp,dc=com
├── ou=Devices (受控设备容器，device + eidmpDevice)
│   └── cn=DEV-0001,ou=Devices,dc=eidmp,dc=com
├── ou=DeviceGroups (受控设备组容器，groupOfNames + member)
│   └── cn=HQ_AP,ou=DeviceGroups,dc=eidmp,dc=com
├── ou=ServiceAccounts (接入设备服务账号容器)
│   └── cn=ac_01,ou=ServiceAccounts,dc=eidmp,dc=com
└── ou=Policies (ppolicy 密码策略容器)
    └── cn=default,ou=Policies,dc=eidmp,dc=com
```

> 用户条目 objectClass 为 `top, person, organizationalPerson, inetOrgPerson, shadowAccount`（发布内置身份主键 Schema 后自动叠加 `eidmpUser` 辅助类，OID `1.3.6.1.4.1.<PEN>.2.1002`，同时可叠加已发布的企业自定义人员 AUXILIARY 类）；受控设备条目为 `top, device, eidmpDevice`；用户组与设备组均为 `top, groupOfNames`；服务账号条目为 `top, organizationalRole, simpleSecurityObject`。

### 4.1 用户对象核心属性清单

| 属性名称 (Attribute) | 数据类型 | 业务含义 | 示例值 |
|---|---|---|---|
| `eidmpUserID` | String | **平台人员全局唯一主键**（对应 `idm_user.user_id` UUID，与受控设备 `eidmpOwnerUserID` 严格对应）；归属内置辅助类 `eidmpUser`（预留 OID `.1.1013` / `.2.1002`），发布后自动追加 MDB `eq` 索引；存量老用户可通过全量同步补齐 | `550e8400-e29b-41d4-a716-446655440001` |
| `uid` | String | 登录账号/用户名（唯一登录名，RDN） | `zhangsan` |
| `cn` | String | 姓名 / 显示全称 | `张三` |
| `displayName` | String | 友好显示名称，平台与 `cn` / `sn` 取同一值 | `张三` |
| `mail` | String | 电子邮箱 | `zhangsan@company.com` |
| `telephoneNumber` | String | 联系电话/手机号 | `13800000001` |
| `departmentNumber` | String | 所属部门编码 | `LINE` |
| `ou` | String | 所属部门名称 | `有线开发组` |
| `gender` | String | 性别，**自定义扩展属性**，需平台发布 schema 并挂到 AUXILIARY 类后才有值 | `男` |
| `shadowExpire` | Integer | **停用/离职/待激活判定依据**：停用/离职/待激活保护写 `1` (已过期)，正常写 `-1` | `1` |
| `employeeType` | String | **业务状态枚举**：`PENDING_ACTIVE` (待激活保护)、`NORMAL` (正常激活)、`DISABLED` (冻结已停用)、`RESIGNED` (离职已注销) | `PENDING_ACTIVE` |
| `pwdAccountLockedTime` | Timestamp | ppolicy 因密码连续失败锁定时由服务端写入的操作属性 | `000001010000Z` |
| `memberOf` | Multi-String | 仅当服务端启用 `memberof` overlay 时才存在的操作属性；平台未启用，用户条目通常不含此属性 | `cn=DEV_GRP,ou=Groups,dc=eidmp,dc=com` |

> **用户组关系**：平台以 `ou=Groups` 下的 `groupOfNames.member` 正向存储成员 DN。C SDK 先尝试读 `memberOf`，为空时自动反向检索 `(&(objectClass=groupOfNames)(|(member=<user_dn>)(uniqueMember=<user_dn>)))`，输出 `组代号 (描述)`。客户端**不得**假定用户条目必然带 `memberOf`。
> **用户组增量口径**：需要实时感知用户组本体或成员变化时，使用 5.3 规范的 `group.*` 事件（`object_type=group`、`object_id=group_id`、`data.member_users` 为变更后全量用户名列表），而不是反复 LDAP 轮询；全量基线仍可通过 `/identity-api/v1/sync/full` 的 `groups` 字段取得。LDAP `groupOfNames.member` 仍是目录侧的权威投影，事件与 LDAP 双写不保证在同一事务内，目录对账以 LDAP 为准。
> **准入与待激活判定**：设备拉取目录时，优先读取 `employeeType` 作为本地展示状态。当 `employeeType == "PENDING_ACTIVE"` 或 `shadowExpire == 1`（或 `pwdAccountLockedTime` 存在）时，AC 应判定为未激活或锁定保护，直接拒绝网络准入接入。

### 4.2 受控设备对象核心属性清单 (`ou=Devices`)

受控设备条目位于 `ou=Devices,<base_dn>`，DN 规则为 `cn=<DEVICE_UUID>,ou=Devices,dc=eidmp,dc=com`（`DEVICE_UUID` 为大写归一化标识）。对象类为 `top, device, eidmpDevice`（`eidmpDevice` 为 `AUXILIARY` 自定义类，预留 OID `1.3.6.1.4.1.<PEN>.2.1001`，需在平台【配置发布与版本回滚】页正式发布后生效；发布时平台自动为下表标注 `eq` 的 6 个高频属性追加 MDB 索引）：

| 属性名称 (Attribute) | OID 偏移 / 来源 | 索引 | 数据类型 | 业务含义与口径 | 示例值 |
|---|---|---|---|---|---|
| `cn` | 标准 (`device`) | — | String | 条目 RDN，与 `eidmpDeviceUUID` 相同（大写） | `DEV-0001` |
| `serialNumber` | 标准 (`device`) | — | String | 设备硬件序列号（SN，为空时不写入属性） | `SN123456` |
| `eidmpDeviceUUID` | `.1.1001` | `eq` | String | 设备全局唯一标识（大写归一化，稳定主键） | `DEV-0001` |
| `eidmpDeviceName` | `.1.1002` | — | String | 设备名称 | `AP-001` |
| `eidmpDeviceType` | `.1.1003` | `eq` | String | 叶子设备分类编码（`category_code`） | `NETWORK.AP` |
| `eidmpDeviceCategoryPath` | `.1.1004` | — | String | 设备分类物化路径（便于按大类/小类前缀检索） | `/1/3/` |
| `eidmpDeviceOS` | `.1.1005` | — | String | 操作系统枚举码或 `OTHER:<自定义文本>` | `OTHER:厂商定制系统` |
| `eidmpManufacturer` | `.1.1006` | — | String | 制造厂商 | `华为` |
| `eidmpProductModel` | `.1.1007` | — | String | 产品型号 | `AP4050DN-E` |
| `eidmpMACAddress` | `.1.1008` | `eq` | String | **固定MAC**（主物理网卡 MAC，小写冒号归一化 `aa:bb:cc:dd:ee:ff`） | `aa:bb:cc:dd:ee:ff` |
| `eidmpOwnerUserID` | `.1.1009` | `eq` | String | 关联使用人平台主键 `user_id`（与 `ou=Users` 中 `eidmpUserID` 对应，公共设备可为空） | `550e8400-e29b-41d4-a716-446655440001` |
| `eidmpOwnershipType` | `.1.1010` | — | String | 所有权类型：`COMPANY`（企业资产） / `PERSONAL`（个人 BYOD） | `COMPANY` |
| `eidmpDeptID` | `.1.1011` | — | String | 所属部门 ID（字符串整数，未归属时为 `"0"`） | `12` |
| `eidmpDeviceStatus` | `.1.1012` | `eq` | String | **设备准入状态**：`ACTIVE`（正常放行）、`DISABLED`（停用拒绝）、`SCRAPPED`（报废拒绝） | `ACTIVE` |
| `eidmpAuxiliaryMAC` | `.1.1014` | `eq` | Multi-String | **辅助MAC**（伪随机 MAC，小写冒号归一化，单台设备最多 10 个，全局唯一） | `02:11:22:33:44:55` |

> **受控设备准入与伪随机 MAC 提示**：
> - 仅当 `eidmpDeviceStatus == "ACTIVE"` 时才判定设备处于可准入状态；`DISABLED` 与 `SCRAPPED` 均应拒绝准入或降级隔离。
> - 终端按 MAC 检索时，客户端须先将输入 MAC 归一化为小写冒号格式（`aa:bb:cc:dd:ee:ff`），再通过联合过滤器 `(|(eidmpMACAddress=<mac>)(eidmpAuxiliaryMAC=<mac>))` 检索，同时命中 `eidmpMACAddress eq` 与 `eidmpAuxiliaryMAC eq` 索引。
> - 对于开启「私有 Wi-Fi 地址 / 随机 MAC」的移动终端（iOS/Android/Windows），用户可将固定规则生成的伪随机 MAC 录入「辅助MAC」（最多 10 条），AC/RADIUS 可直接通过 `eidmpAuxiliaryMAC` 放行；对于每次漫游完全无规律变化随机 MAC 的场景，仍建议结合 802.1X 证书（SAN/CN 携带 `eidmpDeviceUUID`）或企业 SSID 策略联动判定。
> - **设备与人员双向直查**：拿到受控设备的 `eidmpOwnerUserID` 后，可在 `ou=Users,<base_dn>` 下通过 `(&(objectClass=inetOrgPerson)(eidmpUserID=<owner_user_id>))` 直接反查使用人（命中 `eidmpUserID eq` 索引）；反之，拿到用户的 `eidmpUserID` 后，也可在 `ou=Devices,<base_dn>` 下通过 `(&(objectClass=eidmpDevice)(eidmpOwnerUserID=<user_id>))` 检索该员工名下全部受控设备。

### 4.3 受控设备组对象与占位 DN 过滤约定 (`ou=DeviceGroups`)

受控设备组条目位于 `ou=DeviceGroups,<base_dn>`，DN 规则为 `cn=<GROUP_CODE>,ou=DeviceGroups,dc=eidmp,dc=com`（`GROUP_CODE` 大写归一化），对象类为 `top, groupOfNames`：

| 属性名称 (Attribute) | 数据类型 | 业务含义 | 示例值 |
|---|---|---|---|
| `cn` | String | 设备组唯一编码（大写） | `HQ_AP` |
| `description` | String | 设备组名称及描述（格式为 `组名称` 或 `组名称 (描述)`） | `总部无线AP组 (办公区接入点)` |
| `member` | Multi-String | 成员受控设备完整 DN 列表 | `cn=DEV-0001,ou=Devices,dc=eidmp,dc=com` |

> [!WARNING]
> **空组占位 DN 过滤红线**：`groupOfNames` 按 RFC 4519 要求至少包含一个 `member` 属性值。当设备组为空时，平台会在 `member` 中写入占位 DN `cn=admin,<base_dn>`（默认 `cn=admin,dc=eidmp,dc=com`）。**所有外部客户端与 C-SDK 解析设备组成员或统计成员数量时，必须忽略该占位 DN**，严禁将其误识别为受控设备。

---

## 5. 客户端核心接口与逻辑设计

客户端程序需封装以下 4 个标准操作接口：

### 5.1 接口 1：连接与握手 (`Connect & StartTLS`)
- **功能**：与 LDAP 服务端建立 TCP 套接字连接，并按需协商 TLS 安全通道。
- **输入参数**：`host`, `port`, `encryption_mode`, `ca_cert`, `insecure_skip_verify`（生产恒为 `false`）
- **处理要求**：
  1. 创建 Socket 连接，设置连接超时（≤ 5s）。
  2. 若 `encryption_mode == StartTLS`，发起 `ExtendedRequest(1.3.6.1.4.1.1466.20037)` 完成 TLS 升级；若为 `LDAPS`，在建立连接时直接完成 TLS 握手。
  3. 严格校验下必须载入 `ca_cert` 指向的 CA 根证书并检查 TLS 选项设置结果；缺 CA 或设置失败直接返回错误，不回退到弱校验。
- **输出返回**：`LdapConnection` 句柄或错误码（如连接超时、证书无效等）。

### 5.2 接口 2：服务账号绑定认证 (`Bind`)
- **功能**：使用预设的只读服务账号与密码完成权限校验。
- **输入参数**：`bind_dn`, `bind_password`
- **处理要求**：
  - 发送 LDAP `SimpleBindRequest`，验证设备身份并获取后续查询授权。
- **输出返回**：`BindResult`（成功为 `LDAP_SUCCESS (0)`；失败返回原因码，如 `LDAP_INVALID_CREDENTIALS (49)`）。

### 5.3 接口 3：用户目录信息检索 (`Search`)

客户端根据实际业务场景调用以下两类查询实现：

#### A. 单用户准入检索（精确查询）
- **接口目标**：设备在网络准入阶段根据终端输入的用户名验证用户存在性并拉取鉴权属性。
- **输入参数**：
  - `BaseDN`：如 `ou=Users,dc=eidmp,dc=com`
  - `Scope`：`Subtree (2)`
  - `DerefAliases`：`NeverDerefAliases (0)`
  - `SizeLimit`：`1`（单用户精确匹配）
  - `TimeLimit`：`timeout_seconds`（建议 3~5 秒）
  - `Filter`：
    - 按登录账号：`(&(objectClass=inetOrgPerson)(uid=用户输入账号))`，**用户名必须先按 RFC 4515 转义** `( ) * \`
    - 按平台主键反查（如由设备 `eidmpOwnerUserID` 反查使用人）：`(&(objectClass=inetOrgPerson)(eidmpUserID=目标user_id))`（命中 `eidmpUserID eq` 索引，同样需 RFC 4515 转义）
  - `Attributes`：`["eidmpUserID", "uid", "cn", "gender", "mail", "telephoneNumber", "departmentNumber", "ou", "memberOf", "shadowExpire", "pwdAccountLockedTime", "employeeType"]`
- **输出返回**：`eidmp_user_entry_t`；条目不存在返回 `EIDMP_ERR_NOT_FOUND`。`is_locked` 由 `shadowExpire` / `pwdAccountLockedTime` 共同判定；`groups` 在 `memberOf` 缺失时由反向组检索补齐。

#### B. 全量/增量用户目录同步（分页遍历）
- **接口目标**：设备本地离线缓存/周期同步用户目录树。
- **输入参数**：
  - `BaseDN`：`ou=Users,dc=eidmp,dc=com`
  - `Scope`：`Subtree (2)`
  - `Filter`：`(objectClass=inetOrgPerson)`
  - `PageSize`：`200`（带 `RFC 2696 Simple Paged Results` 控制扩展；CLI `--paged` 使用 `50`）
- **处理要求**：
  - 循环发起分页检索，每次携带上一次返回的 `cookie`，直至服务端返回的 `cookie` 为空。
  - 分页用于**流式控制单次响应体积**；平台未配置 `olcSizeLimit` / `olcLimits`，OpenLDAP 上游默认上限 500 仍然存在，不能把分页当作放宽服务端上限的手段。
- **输出返回**：通过 `eidmp_page_callback_t` 每解析一条用户即回调一次，SDK 不缓存全量列表；回调返回非 0 可提前中止遍历。

#### C. 受控设备与设备组检索（准入核验与全量校准）
平台 HTTP 全量导出接口 `/identity-api/v1/sync/full` **不导出受控设备与设备组**；下游系统首次全量初始化、周期校准或终端上线实时查验设备状态，一律直连 OpenLDAP 检索 `ou=Devices` 与 `ou=DeviceGroups`。用户组不在此限制内：全量基线由 `/sync/full` 的 `groups` 字段导出，实时变更由 5.3 规范中的 `group.*` 事件推送：

- **按 MAC / UUID 精准查询受控设备**：
  - `BaseDN`：`ou=Devices,dc=eidmp,dc=com`
  - `Scope`：`Subtree (2)`，`SizeLimit`：`1`
  - `Filter`：
    - 按 MAC（同时匹配固定 MAC 与辅助 MAC）：`(&(objectClass=eidmpDevice)(|(eidmpMACAddress=<小写冒号MAC>)(eidmpAuxiliaryMAC=<小写冒号MAC>)))`（命中 `eidmpMACAddress` 与 `eidmpAuxiliaryMAC` `eq` 索引）
    - 按 UUID：`(&(objectClass=eidmpDevice)(eidmpDeviceUUID=<大写UUID>))`（命中 `eidmpDeviceUUID eq` 索引）
  - `Attributes`：`["cn", "serialNumber", "eidmpDeviceUUID", "eidmpDeviceName", "eidmpDeviceType", "eidmpDeviceCategoryPath", "eidmpDeviceOS", "eidmpManufacturer", "eidmpProductModel", "eidmpMACAddress", "eidmpAuxiliaryMAC", "eidmpOwnerUserID", "eidmpOwnershipType", "eidmpDeptID", "eidmpDeviceStatus"]`
  - **所属设备组反查**：平台未启用 `memberof` overlay，需在 `ou=DeviceGroups,<base_dn>` 下反向检索 `(&(objectClass=groupOfNames)(member=<device_dn>))` 获取设备所属组列表。
- **全量分页拉取受控设备 / 设备组**：
  - 设备分页：`BaseDN="ou=Devices,dc=eidmp,dc=com"`，`Filter="(&(objectClass=device)(objectClass=eidmpDevice))"`，带 RFC 2696 分页控制（`PageSize=200`）。
  - 设备组分页：`BaseDN="ou=DeviceGroups,dc=eidmp,dc=com"`，`Filter="(objectClass=groupOfNames)"`，`Attributes=["cn", "description", "member"]`；解析 `member` 时**必须剔除占位 DN `cn=admin,<base_dn>`**。

### 5.4 接口 4：连接释放与关闭 (`Unbind / Close`)
- **功能**：主动通知服务端释放会话资源并断开 TCP 连接。
- **处理要求**：发送 LDAP `UnbindRequest` 并关闭底层的 Socket 句柄。

---

## 6. 交互时序流程

```mermaid
sequenceDiagram
    autonumber
    participant Device as 设备端客户端程序
    participant LDAP as EIDMP (OpenLDAP)

    Note over Device,LDAP: 阶段一：建立安全传输与鉴权
    Device->>LDAP: TCP SYN (连接 host:port)
    LDAP-->>Device: TCP ACK
    opt 加密模式为 StartTLS
        Device->>LDAP: StartTLS ExtendedRequest
        LDAP-->>Device: StartTLS Response (OK)
        Device->>LDAP: TLS Handshake (握手与证书交换)
        LDAP-->>Device: TLS Ready
    end
    Device->>LDAP: SimpleBindRequest (bind_dn, bind_password)
    LDAP-->>Device: BindResponse (ResultCode: 0 SUCCESS)

    Note over Device,LDAP: 阶段二：用户目录信息查询
    Device->>LDAP: SearchRequest (BaseDN, Filter, Scope, Attributes)
    LDAP-->>Device: SearchResultEntry (返回用户属性: uid, cn, mail, etc.)
    LDAP-->>Device: SearchResultDone (ResultCode: 0 SUCCESS)

    Note over Device,LDAP: 阶段三：连接释放 (或放回连接池)
    Device->>LDAP: UnbindRequest
    Device->>LDAP: TCP Close
```

---

## 7. 设备端关键开发细节与可靠性规范

> [!NOTE]
> 本节为**设备侧接入规范**。官方 C SDK 只提供单次 `eidmp_ldap_ping()`（Root DSE 探测，固定 2 秒超时）与 `eidmp_ldap_destroy()`，未实现连接池、定时心跳调度与自动重连退避；这三项需由设备主进程在调用层实现。

### 7.1 连接复用与长连接保活
1. **连接池设计**：建议维护微型连接池（如并发 5~10 个活跃连接），避免高频建立 TCP 与 TLS 握手带来的开销。
2. **主动心跳探活**：空闲连接每隔 30~60 秒调用 `eidmp_ldap_ping()`（`BaseDN=""`, `Scope=Base`, `Filter="(objectClass=*)"`, `Attributes=["1.1"]`），检测到断链及时剔除并重连。

### 7.2 断网重连与重试退避策略
- 网络闪断或服务端短暂重启时，客户端严禁在紧凑死循环中持续重试。
- 采用**指数退避（Exponential Backoff）算法**（例如初次重试 1s、2s、4s，最大上限 30s）。

### 7.3 内存与凭据安全要求
1. **防明文落盘**：设备闪存/配置文件中严禁明文保存 `bind_password`，必须使用设备本地硬件安全芯片（SE/TPM）或主密钥对称加密（如 AES-256-GCM / SM4-GCM）后保存。
2. **日志脱敏红线**：设备调试日志中，严禁在日志打印 `bind_password`、用户密码等机密属性。

---

## 8. 联调验证与故障诊断指南

### 8.1 标准 CLI 快速联调命令模板

在设备端或同网段宿主机上，可先使用标准的 `ldapsearch` 命令行工具验证配置参数的正确性：

```bash
# 1. 验证简单绑定与单用户检索 (明文 389 端口)
ldapsearch -x -H ldap://<LDAP_IP>:389 \
  -D "cn=ac_01,ou=ServiceAccounts,dc=eidmp,dc=com" \
  -w "你的服务账号密码" \
  -b "ou=Users,dc=eidmp,dc=com" \
  -s sub \
  "(&(objectClass=inetOrgPerson)(uid=zhangsan))" \
  eidmpUserID uid cn mail telephoneNumber

# 1.1 按平台主键 eidmpUserID 反查人员（例如由受控设备 eidmpOwnerUserID 联动定位使用人）
LDAPTLS_CACERT=/etc/openldap/certs/ldap-ca.crt \
ldapsearch -x -H ldaps://<LDAP_IP>:636 \
  -D "cn=ac_01,ou=ServiceAccounts,dc=eidmp,dc=com" \
  -w "你的服务账号密码" \
  -b "ou=Users,dc=eidmp,dc=com" \
  "(&(objectClass=inetOrgPerson)(eidmpUserID=550e8400-e29b-41d4-a716-446655440001))" \
  eidmpUserID uid cn mail ou employeeType

# 2. 验证加密传输与属性拉取 (StartTLS 方式)
ldapsearch -x -ZZ -H ldap://<LDAP_IP>:389 \
  -D "cn=ac_01,ou=ServiceAccounts,dc=eidmp,dc=com" \
  -w "你的服务账号密码" \
  -b "ou=Users,dc=eidmp,dc=com" \
  "(objectClass=inetOrgPerson)"

# 3. 按 MAC 地址检索受控设备（同时匹配固定MAC与辅助MAC，LDAPS 636，严格校验 CA）
LDAPTLS_CACERT=/etc/openldap/certs/ldap-ca.crt \
ldapsearch -x -H ldaps://<LDAP_IP>:636 \
  -D "cn=ac_01,ou=ServiceAccounts,dc=eidmp,dc=com" \
  -w "你的服务账号密码" \
  -b "ou=Devices,dc=eidmp,dc=com" \
  "(&(objectClass=eidmpDevice)(|(eidmpMACAddress=aa:bb:cc:dd:ee:ff)(eidmpAuxiliaryMAC=aa:bb:cc:dd:ee:ff)))" \
  eidmpDeviceUUID eidmpDeviceName eidmpDeviceType eidmpMACAddress eidmpAuxiliaryMAC eidmpDeviceStatus

# 4. 检索受控设备组（解析 member 时须忽略空组占位 DN cn=admin,dc=eidmp,dc=com）
LDAPTLS_CACERT=/etc/openldap/certs/ldap-ca.crt \
ldapsearch -x -H ldaps://<LDAP_IP>:636 \
  -D "cn=ac_01,ou=ServiceAccounts,dc=eidmp,dc=com" \
  -w "你的服务账号密码" \
  -b "ou=DeviceGroups,dc=eidmp,dc=com" \
  "(objectClass=groupOfNames)" \
  cn description member
```

### 8.2 常见 LDAP 错误码排错对照表

| LDAP 错误码 (Result Code) | 错误定义 | 产生原因分析 | 解决措施 |
|---|---|---|---|
| **0** | `LDAP_SUCCESS` | 操作成功 | 正常状态 |
| **49** | `LDAP_INVALID_CREDENTIALS` | 账号或密码错误 | 检查设备填写的 `bind_dn` 是否拼写错误，或 `bind_password` 不匹配 |
| **32** | `LDAP_NO_SUCH_OBJECT` | 基准 DN 节点不存在 | 检查 `base_dn` 是否拼写有误（如写错了根域后缀） |
| **4** | `LDAP_SIZELIMIT_EXCEEDED` | 搜索结果数量超限 | 平台未配置 `olcSizeLimit`，走 OpenLDAP 上游默认 500 条上限；客户端全量拉取时**必须开启分页模式**，且分页不能放宽该上限 |
| **50** | `LDAP_INSUFFICIENT_ACCESS_RIGHTS` | 权限不足 | 服务端 ACL 未放行该服务账号读取指定对象或属性 |
| **81** | `LDAP_SERVER_DOWN` | 无法连接服务端 | 检查网络连通性、防火墙端口（389/636）及 TLS 证书信任链路 |

---

## 9. 平台官方客户端实现与形态选型指南（C 语言单轨）

为满足**网络硬件设备（AC/网关/嵌入式）**的极低资源开销与原生 C 进程嵌入需求，EIDMP 平台提供 `libeidmp-ldap` C-SDK 与随附诊断 CLI；平台侧诊断与部署能力分别由 Web LDAP 调试器和 `identity-cli` 部署期命令承担，不构成第二套客户端实现。

### 9.1 C-SDK 能力与边界

| 评估维度 | 设备端轻量 C-SDK (`libeidmp-ldap`) |
|---|---|
| **核心定位** | 网络设备内嵌 SDK / 嵌入式轻量 CLI |
| **主要适用对象** | 无线控制器 (AC)、网络网关、防火墙、FreeRADIUS / PAM 扩展插件 |
| **操作系统与架构** | Linux (Ubuntu/CentOS/UOS/Kylin)、OpenWrt、嵌入式 RTOS；支持 x86_64, aarch64, mips, mipsel, armhf |
| **分发与集成形态** | 静态库 (`.a`)、动态库 (`.so`)、微型 CLI 二进制 (`eidmp-ldap-client`) |
| **运行时开销** | 二进制产物 ≤ 300KB，内存基线 ≤ 1MB |
| **多线程与宿主契合度** | 纯 POSIX 线程安全设计，以会话句柄隔离状态，无独立 GC，直接嵌入设备已有 C 守护进程 |
| **外部运行依赖** | 系统 `libldap` / `liblber` 与标准 OpenSSL；传输层固定 ECDSA 算法轨，无 GmSSL / SM2 分支 |
| **未实现能力** | 连接池、定时心跳调度、断网自动重连退避（由设备主进程实现，见 §7） |

---

### 9.2 C 语言轻量客户端 SDK 设计规范 (`libeidmp-ldap`)

针对 C/C++ 架构的网络硬件设备，平台在 [`src/client-c/`](../../src/client-c/README.md) 提供标准 C-SDK 实现。

#### A. 对外接口契约

完整公开接口以 [4.1-C 语言设备端 LDAP 客户端开发设计文档](./5.1-企业身份目录管理平台——C语言设备端LDAP客户端开发设计文档.md) §3 及 `src/client-c/include/` 下的头文件为准，本规范不重复声明代码。要点：

- 头文件拆分为 `eidmp_ldap.h`（API）、`eidmp_types.h`（数据结构）、`eidmp_errno.h`（错误码与 `eidmp_strerror`）。
- `eidmp_ldap_config_t` 使用定长字符数组：`host[256]`、`ca_cert_path[512]`、`bind_dn[256]`、`bind_password[128]`，**不是** `const char *`；调用方需自行保证不越界。
- 公开 API 包含基础与用户接口（`eidmp_ldap_init` / `eidmp_ldap_bind` / `eidmp_ldap_get_user_by_uid` / `eidmp_ldap_get_user_by_id` / `eidmp_ldap_search_paged` / `eidmp_ldap_ping` / `eidmp_ldap_free_user` / `eidmp_ldap_destroy`），以及面向受控设备与设备组的扩展查询接口（`eidmp_ldap_get_device_by_mac` / `eidmp_ldap_get_device_by_uuid` / `eidmp_ldap_search_devices_paged` / `eidmp_ldap_search_device_groups_paged` / `eidmp_ldap_free_device` / `eidmp_ldap_free_device_group`，详见 5.1 设计文档 §3.3）。
- `eidmp_user_entry_t` 含 `user_id`（`eidmpUserID`）、`uid`、`cn`、`gender`、`department_name`、`groups`、`is_locked` 等字段；`eidmp_ldap_free_user()` 按值传参，调用方需自行把指针置空。

#### B. 设备端主程序集成调用范式 (C 示例)

```c
// 引入 EIDMP 客户端头文件
#include "eidmp_ldap.h"
#include <stdio.h>

int authenticate_network_user(const char *input_username) {
    eidmp_ldap_ctx_t *ldap_ctx = NULL;
    eidmp_ldap_config_t config = {
        .host = "192.168.1.10",
        .port = 389,
        .enc_mode = EIDMP_ENC_STARTTLS,
        .ca_cert_path = "/etc/openldap/certs/ldap-ca.crt",
        .insecure_skip_verify = false,
        .bind_dn = "cn=ac_01,ou=ServiceAccounts,dc=eidmp,dc=com",
        .bind_password = "DecryptedSecretPassword", // 内存中由硬件安全芯片解密后传入
        .timeout_seconds = 3
    };

    // 1. 初始化客户端并完成 TLS 协商
    if (eidmp_ldap_init(&ldap_ctx, &config) != 0) {
        fprintf(stderr, "LDAP 客户端连接初始化失败\n");
        return -1;
    }

    // 2. 服务账号认证绑定
    if (eidmp_ldap_bind(ldap_ctx) != 0) {
        fprintf(stderr, "服务账号 Bind 失败\n");
        eidmp_ldap_destroy(ldap_ctx);
        return -1;
    }

    // 3. 执行单用户精确检索
    eidmp_user_entry_t *user = NULL;
    int ret = eidmp_ldap_get_user_by_uid(ldap_ctx, "ou=Users,dc=eidmp,dc=com", input_username, &user);
    if (ret == 0 && user != NULL) {
        if (user->is_locked) {
            printf("用户 [%s] 状态为停用/锁定，拒绝准入\n", user->uid);
        } else {
            printf("用户 [%s] 校验通过，所属部门: %s\n", user->cn, user->department_name);
        }
        eidmp_ldap_free_user(user);
    } else {
        printf("未查找到用户 [%s]，拒绝放行\n", input_username);
    }

    // 4. 会话释放
    eidmp_ldap_destroy(ldap_ctx);
    return (ret == 0) ? 0 : -1;
}
```

---

### 9.3 典型接入系统选型决策树

```text
外部接入系统 / 设备选型
│
├── 嵌入式网络设备 / 交换机 / AC 无线控制器 / 防火墙
│   ├── 设备已有内置 LDAP 客户端模块 ──────────> 直接按本规范【第 2 节】配置参数接入
│   └── 设备需自研内嵌 C/C++ 业务逻辑 ─────────> 采用官方 C 语言轻量 SDK (libeidmp-ldap)
│
├── 认证中继服务 (FreeRADIUS / 操作系统 PAM)
│   ├── 原生模块已满足业务场景 ────────────────> 配置 FreeRADIUS rlm_ldap 模块
│   └── 需定制高级算法 / 本地安全缓存 ─────────> 基于 C-SDK 编译自定义 pam_eidmp.so
│
├── 企业级业务系统 (CIS / 运维管理系统 / 微服务)
│   └── 业务代码内集成查询 ────────────────────> 采用上层开发语言原生 LDAP 驱动（如 go-ldap、Spring Security LDAP）
│
└── 现场实施工程师排查 / 离线联调 ────────────> 采用 SDK 随附 eidmp-ldap-client CLI 或平台 Web LDAP 调试器
```


