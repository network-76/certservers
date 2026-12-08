# EIDMP C 语言设备端 LDAP 客户端 SDK (`client-c`)

**所属项目：** 企业身份目录管理平台 (EIDMP)  
**模块定位：** 网络硬件设备 (AC、网关、VPN、交换机) 与 FreeRADIUS/PAM 嵌入式 C 客户端套件  
**规范文档：** [5.1-企业身份目录管理平台——C语言设备端LDAP客户端开发设计文档.md](../../doc/09_外部接入开发规范/5.1-企业身份目录管理平台——C语言设备端LDAP客户端开发设计文档.md)  
**硬性开发红线：** **单文件行数严禁超过 700 行**；核心源文件建议控制在 200~550 行。

---

## 1. 模块设计与目录结构

```text
client-c/
├── CMakeLists.txt              # CMake 跨平台构建脚本
├── Makefile                    # 极简通用 Makefile
├── README.md                   # 本说明文档
├── include/                    # 对外公开头文件
│   ├── eidmp_ldap.h            # 主入口 API 声明（含用户、受控设备与设备组接口）
│   ├── eidmp_types.h           # 公开数据结构体与枚举
│   └── eidmp_errno.h           # 错误码体系定义
├── src/                        # 内部核心源码实现
│   ├── eidmp_internal.h        # 内部宏、共享工具与不透明句柄结构定义
│   ├── eidmp_client.c          # 顶层调度与会话上下文管理
│   ├── eidmp_conn.c            # TCP 建立、超时与 TLS/StartTLS 握手
│   ├── eidmp_bind.c            # 服务账号 Bind 认证与凭据擦除
│   ├── eidmp_search.c          # 用户精确查询、属性解析与 RFC 2696 分页
│   ├── eidmp_device_search.c   # 受控设备 (ou=Devices) 与设备组 (ou=DeviceGroups) 精准/分页检索
│   ├── eidmp_heartbeat.c       # 空闲心跳保活与 Root DSE 探活
│   └── eidmp_mem.c             # 内存申请、深拷贝、安全释放与根 DN 提取
├── cmd/                        # 独立轻量 CLI 调试工具
│   └── main.c                  # eidmp-ldap-client 命令行源码
├── examples/                   # 设备端主进程内嵌调用范例
│   ├── ac_auth_demo.c          # AC 控制器用户与受控设备准入鉴权调用范例
│   └── Makefile.example        # 外部项目链接编译范例
└── tests/                      # 纯 C 单元测试套件
    └── test_device_utils.c     # MAC/UUID 归一化、占位 DN 过滤、RDN 提取与内存安全测试
```

---

## 2. 编译与构建说明

### 2.1 本地编译 (Ubuntu / Debian / CentOS / Kylin)

确保已安装基础工具链：
```bash
sudo apt-get install -y build-essential cmake libldap2-dev libssl-dev
```

使用 CMake 进行构建：
```bash
mkdir -p build && cd build
cmake ..
make -j4
```

或使用极简 Makefile 构建并运行单元测试：
```bash
make
make cli
make demo
make test
```

编译产物：
- `libeidmp-ldap.a`：静态链接库（适用于将 SDK 直接打包进设备主程序）
- `libeidmp-ldap.so`：动态共享库
- `eidmp-ldap-client`：独立诊断 CLI 工具

---

### 2.2 嵌入式交叉编译

针对 MIPS、ARM 等常见网络硬件架构，通过设置交叉编译器完成构建：

```bash
# 交叉编译至 ARM64
cmake -DCMAKE_C_COMPILER=aarch64-linux-gnu-gcc .. && make

# 交叉编译至 MIPS (常见路由/交换设备)
cmake -DCMAKE_C_COMPILER=mips-linux-gnu-gcc .. && make
```

---

## 3. 独立调试工具 (`eidmp-ldap-client`) 使用指南与命令速查

`eidmp-ldap-client` 是轻量级的独立调试与现场排障 CLI 工具，体积轻量，可随设备固件分发或供现场运维工程师进行协议连通性、用户及受控设备/设备组检索验证。

### 3.1 命令行参数说明

| 短选项 | 长选项 | 类型 / 默认值 | 说明 |
|---|---|---|---|
| `-h` | `--host` | 字符串 (默认: `127.0.0.1`) | LDAP 服务端 IP 地址或主机域名 |
| `-p` | `--port` | 整数 (默认: `389`) | LDAP 服务端端口；**CLI 不会随 `-m` 自动切换端口**：明文/StartTLS 用 `389`，`-m ldaps` 必须显式加 `-p 636` |
| `-m` | `--mode` | 枚举 (默认: `starttls`) | 传输加密模式：`none` (明文) \| `starttls` (升级TLS) \| `ldaps` (原生TLS) |
| `-k` | `--insecure` | 开关标记 (默认: 关闭) | 跳过 CA 证书有效性验证；**仅现场排障使用**，生产设备必须导入 CA |
| `-c` | `--ca` | 文件路径 | CA 根证书 PEM 文件路径；严格校验下**必填**（平台自签 CA，系统信任库无法校验） |
| `-D` | `--bind-dn` | 字符串 | 由【接入管理】凭据弹窗复制，格式为 `cn=<类型>_<名称>,ou=ServiceAccounts,dc=eidmp,dc=com` |
| `-w` | `--bind-pw` | 字符串 | 服务账号鉴权密钥/密码 |
| `-b` | `--base-dn` | 字符串 (按操作自动默认) | 查询 Base DN；未显式传入时，用户操作默认 `ou=Users,...`，设备操作默认 `ou=Devices,...`，设备组操作默认 `ou=DeviceGroups,...` |
| `-u` | `--uid` | 字符串 | 单用户准入检索模式：指定要精确查询的用户登录名 |
| - | `--user-id` | 字符串 | 按平台主键 `eidmpUserID` 精准反查用户（与受控设备 `eidmpOwnerUserID` 对应） |
| - | `--ping` | 开关标记 | 心跳健康探测模式：发起轻量 Root DSE 探测服务端存活状态 |
| - | `--paged` | 开关标记 | 用户分页遍历模式：按每页 50 条遍历全量用户目录树 (RFC 2696) |
| - | `--mac` | 字符串 | 按 MAC 精准检索受控设备（自动将 `AA-BB-...`/`AABB...` 归一化为小写冒号格式） |
| - | `--device-uuid` | 字符串 | 按设备 UUID 精准检索受控设备（自动去空白并转大写，适用于 EAP-TLS 证书 UUID 准入） |
| - | `--devices-paged` | 开关标记 | 受控设备全量分页遍历模式：遍历 `ou=Devices` 并反查每台设备所属设备组 |
| - | `--device-groups-paged` | 开关标记 | 受控设备组全量分页遍历模式：遍历 `ou=DeviceGroups` 并自动过滤空组占位 DN |
| - | `--help` | 开关标记 | 打印帮助信息 |

---

### 3.2 调试工具常用命令速查

#### 本机联调速查（WSL，与 slapd 同机）

示例命令里的 `-h 192.168.1.10` 是设备侧地址；在本机联调时换成 `127.0.0.1`，并用真实 CA 文件做严格校验（`-k` 仅用于排障）。接入凭证从【接入管理 → 接入安全凭据】弹窗用「复制」按钮取值：

```bash
# 0. 心跳探测：不需要接入凭证，先跑这条确认链路与证书链
./eidmp-ldap-client -h 127.0.0.1 -p 389 -m starttls \
  -c /etc/openldap/certs/ldap-ca.crt --ping

# 1. 单用户准入检索：需要 -D / -w，-u 填目录里真实存在的 uid
./eidmp-ldap-client -h 127.0.0.1 -p 389 -m starttls \
  -c /etc/openldap/certs/ldap-ca.crt \
  -D "cn=ac_client,ou=ServiceAccounts,dc=eidmp,dc=com" \
  -w "<弹窗中的安全密钥>" \
  -b "ou=Users,dc=eidmp,dc=com" \
  -u "zhangyi"

# 1.1 按平台主键 eidmpUserID 反查用户（如由受控设备 eidmpOwnerUserID 反查使用人）
./eidmp-ldap-client -h 127.0.0.1 -p 389 -m starttls \
  -c /etc/openldap/certs/ldap-ca.crt \
  -D "cn=ac_client,ou=ServiceAccounts,dc=eidmp,dc=com" \
  -w "<弹窗中的安全密钥>" \
  -b "ou=Users,dc=eidmp,dc=com" \
  --user-id "550e8400-e29b-41d4-a716-446655440001"

# 2. 用户分页遍历：列出目录里所有用户
./eidmp-ldap-client -h 127.0.0.1 -p 389 -m starttls \
  -c /etc/openldap/certs/ldap-ca.crt \
  -D "cn=ac_client,ou=ServiceAccounts,dc=eidmp,dc=com" \
  -w "<弹窗中的安全密钥>" \
  -b "ou=Users,dc=eidmp,dc=com" \
  --paged

# 3. 按 MAC 精准查询受控设备（自动归一化大写/连字符，默认 Base DN = ou=Devices,dc=eidmp,dc=com）
./eidmp-ldap-client -h 127.0.0.1 -p 636 -m ldaps \
  -c /etc/openldap/certs/ldap-ca.crt \
  -D "cn=ac_client,ou=ServiceAccounts,dc=eidmp,dc=com" \
  -w "<弹窗中的安全密钥>" \
  --mac "AA-BB-CC-DD-EE-FF"

# 4. 按设备 UUID 精准查询受控设备（自动转大写，适用于 EAP-TLS 证书准入场景）
./eidmp-ldap-client -h 127.0.0.1 -p 636 -m ldaps \
  -c /etc/openldap/certs/ldap-ca.crt \
  -D "cn=ac_client,ou=ServiceAccounts,dc=eidmp,dc=com" \
  -w "<弹窗中的安全密钥>" \
  --device-uuid "dev-0001"

# 5. 受控设备全量分页同步验证
./eidmp-ldap-client -h 127.0.0.1 -p 636 -m ldaps \
  -c /etc/openldap/certs/ldap-ca.crt \
  -D "cn=ac_client,ou=ServiceAccounts,dc=eidmp,dc=com" \
  -w "<弹窗中的安全密钥>" \
  --devices-paged

# 6. 受控设备组全量分页同步验证（空组占位 DN cn=admin,<root_dn> 自动剔除）
./eidmp-ldap-client -h 127.0.0.1 -p 636 -m ldaps \
  -c /etc/openldap/certs/ldap-ca.crt \
  -D "cn=ac_client,ou=ServiceAccounts,dc=eidmp,dc=com" \
  -w "<弹窗中的安全密钥>" \
  --device-groups-paged
```

> Bind 返回 49 (`Invalid credentials`) 时：先用弹窗「复制」取得准确密钥（截图字符易混淆）；仍失败则检查该服务账号是否已同步到 `ou=ServiceAccounts`（重置密钥后需重新同步 / 全量对齐）。

#### 生产网络侧联调示例

```bash
# StartTLS 模式严格证书校验心跳探测
./eidmp-ldap-client -h 192.168.1.10 -p 389 -m starttls -c /etc/openldap/certs/ldap-ca.crt --ping

# LDAPS 模式单用户准入校验
./eidmp-ldap-client -h 192.168.1.10 -p 636 -m ldaps -c /etc/openldap/certs/ldap-ca.crt \
  -D "cn=ac_01,ou=ServiceAccounts,dc=eidmp,dc=com" \
  -w "SecretPassword123" \
  -u "zhangyi"

# LDAPS 模式受控设备全量分页校准
./eidmp-ldap-client -h 192.168.1.10 -p 636 -m ldaps -c /etc/openldap/certs/ldap-ca.crt \
  -D "cn=ac_01,ou=ServiceAccounts,dc=eidmp,dc=com" \
  -w "SecretPassword123" \
  --devices-paged
```

> **证书与端口**：`-k` 表示跳过证书校验，此时不需要 `-c`，但仅用于现场排障；生产设备必须用 `-c` 指定平台 CA 根证书。StartTLS 与 LDAPS 只是「何时建立 TLS」不同，**严格校验要求完全相同**，两者都需要 CA。`-m ldaps` 不会自动改端口，必须显式 `-p 636`。

---

## 4. 设备端快速集成范例

在外部设备的 C/C++ 业务工程中，只需引入头文件并链接 `libeidmp-ldap.a`：

```c
#include "eidmp_ldap.h"

void check_user_and_device_access(const char *username, const char *device_mac) {
    eidmp_ldap_ctx_t *ctx = NULL;
    eidmp_ldap_config_t cfg = {
        .host = "192.168.1.10",
        .port = 636,
        .enc_mode = EIDMP_ENC_LDAPS,
        .insecure_skip_verify = false, // 严格校验只需一份 CA 根证书；-k 仅测试工具使用
        .ca_cert_path = "/etc/openldap/certs/ldap-ca.crt", // 只导入 CA 根证书，不导入服务端叶子证书
        .bind_dn = "cn=ac_01,ou=ServiceAccounts,dc=eidmp,dc=com",
        .bind_password = "SecretPassword",
        .timeout_seconds = 3
    };

    if (eidmp_ldap_init(&ctx, &cfg) == EIDMP_OK && eidmp_ldap_bind(ctx) == EIDMP_OK) {
        // 1. 校验用户准入
        eidmp_user_entry_t *user = NULL;
        if (eidmp_ldap_get_user_by_uid(ctx, "ou=Users,dc=eidmp,dc=com", username, &user) == EIDMP_OK) {
            // 校验 user->is_locked 与 user->groups
            eidmp_ldap_free_user(user);
        }

        // 2. 校验受控设备准入（移动端随机 MAC 场景请改用 eidmp_ldap_get_device_by_uuid）
        eidmp_device_entry_t *device = NULL;
        if (eidmp_ldap_get_device_by_mac(ctx, "ou=Devices,dc=eidmp,dc=com", device_mac, &device) == EIDMP_OK) {
            // 仅 device->is_active == true 时允许放行，结合 device->groups 下发策略
            eidmp_ldap_free_device(device);
        }
    }
    if (ctx) eidmp_ldap_destroy(ctx);
}
```

---

## 5. 与平台目录实现对齐的关键约定

- **服务账号**：Bind DN 由平台【接入管理】生成，RDN 为 `cn=<设备类型>_<客户端名称>`，条目的 objectClass 为 `organizationalRole + simpleSecurityObject`，不使用 `uid=`。
- **用户不可准入判定**：`shadowExpire=1` 表示停用/离职（正常为 `-1`）；`pwdAccountLockedTime` 表示 ppolicy 密码失败锁定；`employeeType=PENDING_ACTIVE` 表示待激活保护。任一命中即 `is_locked = true`。
- **用户组**：服务端未启用 `memberof` overlay，组以 `groupOfNames.member` 存储；SDK 优先读 `memberOf`，为空时反向检索 `member` / `uniqueMember`，输出 `组代号 (描述)`。
- **受控设备与准入判定**：条目位于 `ou=Devices,<root_dn>`，objectClass 为 `device + eidmpDevice`；仅当 `eidmpDeviceStatus` 不区分大小写等于 `"ACTIVE"` 时 `is_active = true`，`DISABLED` / `SCRAPPED` 或缺失均为 `false`。
- **MAC 与 UUID 选型边界**：`eidmp_ldap_get_device_by_mac()` 自动将 `AA-BB-CC-DD-EE-FF` / `AABBCCDDEEFF` 归一化为小写冒号格式并命中 `eidmpMACAddress` 索引，面向固定物理 MAC / 哑终端；移动终端存在随机 MAC 场景时，应通过 EAP-TLS 证书携带 `device_uuid` 并调用 `eidmp_ldap_get_device_by_uuid()`。
- **空设备组占位 DN 过滤**：受 OpenLDAP `groupOfNames` 结构类约束，`ou=DeviceGroups` 下的空设备组会写入占位成员 `cn=admin,<root_dn>`；SDK 解析 `member` 与统计 `member_count` 时自动过滤该占位 DN，空组返回 `member_count = 0`、`member_uuids = NULL`。
- **受控设备与人员双向关联**：平台在发布内置辅助类 `eidmpUser`（OID `.2.1002`）后，会自动向 `ou=Users` 条目写入 `eidmpUserID`（OID `.1.1013`，自动补齐 MDB `eq` 索引，值为 `idm_user.user_id` UUID），与 `ou=Devices` 条目的 `eidmpOwnerUserID` 严格对应；外部客户端拿到设备 `owner_user_id` 后可直接调用 `eidmp_ldap_get_user_by_id()` 反查使用人，或在查询用户后按 `(eidmpOwnerUserID=<user->user_id>)` 检索名下受控设备。
- **扩展属性**：`gender`、人员内置主键 `eidmpUserID`（`eidmpUser`）及 `eidmp*` 设备属性（`eidmpDevice`）均为平台自定义 schema 的 AUXILIARY 属性，需在控制台发布对应 schema 后生效；存量老用户可在发布后执行一次全量同步（`identity-cli -cmd=sync-ldap`）补齐 `eidmpUser` 与 `eidmpUserID`。
- **CA 文件位置**：公开地址 `https://<平台域名>/eidmp/ca.crt` 是下载 URL，其中 `/eidmp/ca.crt` 是 **URL 路径，不是本地路径**。平台侧权威文件为 `/var/lib/eidmp/certs/ldap/ldap-ca.crt`，安装副本为 `/etc/openldap/certs/ldap-ca.crt`；本文所有 `-c` / `ca_cert_path` 示例均使用后者，设备上的实际存放路径由部署时决定。
- **严格校验**：平台 CA 为自签根证书，生产设备必须导入 CA 根证书（不是服务端叶子证书），`insecure_skip_verify` 保持 `false`；`-k` 仅用于 CLI 排障。
