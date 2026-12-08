# 身份与受控设备变更事件接收示例（C 语言）

**模块定位：** 演示业务联动系统一侧如何接收 EIDMP 平台主动推送的**身份/组织（`user.*` / `dept.*` / `group.*`）与受控设备/设备组（`device.*` / `device_group.*`）**变更事件、解密国密报文、按对象类型分发处理并返回回执（ACK）。本目录是**可运行的对接示例**，不是平台运行时组件，也不是 SDK；平台侧实现见 `src/backend/internal/modules/access/webhook_client.go`、`src/backend/internal/infra/outbox/writer.go` 与 `src/backend/internal/modules/device/device_events.go`。

**对接规范：** [5.3-企业身份目录管理平台——业务联动系统接收身份变更推送开发规范.md](../../../doc/09_外部接入开发规范/5.3-企业身份目录管理平台——业务联动系统接收身份变更推送开发规范.md)

---

## 1. 这个例子做什么

```text
EIDMP 平台                             本示例程序
   |  用户/部门/用户组/受控设备/设备组变动   |
   |  1. HTTP POST 密文报文 -----------> | 2. 校验 HmacSM3 完整性
   |                                     | 3. SM4-CBC 解密得到事件 JSON
   |                                     | 4. 按 event_id 判重、按 object_type 分发、落地、打印
   |  <-------------------------------- | 5. POST 上报 ACK 回执
   |  <-------------------------------- | 6. 返回 HTTP 200
```

- 传输层保持普通 HTTP，报文体用国密保护：**SM4-CBC 加密 + HmacSM3 完整性校验**，两个方向都不依赖证书或 CA。
- 密钥复用平台登记的 **AppSecret**，不新增任何凭据、不新增组件。
- 完整支持 20 类增量事件，按 `object_type`（`user` / `department` / `group` / `device` / `device_group`）分发解析并打印业务处理示范（含用户组成员全量刷新、设备停用/报废阻断准入、设备组成员全量刷新提示）。
- 只处理单条 HTTP 请求，不依赖 Web 框架；依赖只有项目已有的 gcc 与 OpenSSL `libcrypto`（`src/README.md` 已列 `libssl-dev`）。

### 1.1 报文格式

HTTP 正文是密文封装，不是明文事件 JSON：

```json
{
  "iv": "16 字节初始向量的标准 Base64",
  "ciphertext": "SM4-CBC/PKCS7 密文的标准 Base64",
  "mac": "HmacSM3 的 64 位小写十六进制值"
}
```

请求头只有 `X-App-Key`，接收方据此选用哪个 AppSecret。

### 1.2 密钥派生与校验顺序

两个子密钥都由 AppSecret 经 HmacSM3 派生，标签必须与平台一致：

```text
enc_key = HmacSM3(key = AppSecret, msg = "EIDMP-WEBHOOK-ENC-V1") 取前 16 字节
mac_key = HmacSM3(key = AppSecret, msg = "EIDMP-WEBHOOK-MAC-V1") 完整 32 字节
```

- `mac` 的覆盖内容是 `iv` 与 `ciphertext` 两个 Base64 字符串用 `.` 连接：`iv_b64 + "." + ciphertext_b64`。
- 必须**先校验 mac、通过后才解密**（Encrypt-then-MAC），不要对未认证的密文执行解密。
- 比对 mac 要用恒定时间比较，字符串必须严格等长且小写。

实现见 `cipher.c`，平台侧对应 `src/backend/internal/infra/crypto/webhook_cipher.go`。

---

## 2. 编译与运行

在 WSL / Linux 环境执行：

```bash
cd src/examples/webhook-receiver
make
```

启动（AppKey 与 AppSecret 从平台【接入管理 → 业务联动系统 → 查看凭据】弹窗复制）：

```bash
./webhook-receiver \
  --app-key ak_xxxxxxxxxxxx \
  --app-secret '<弹窗中的安全密钥>' \
  --port 9000 \
  --ack-url http://127.0.0.1:18080/identity-api/v1/sync/events/ack \
  --system-id receiver_demo \
  --seen-file ./processed_events.log
```

| 参数 | 默认值 | 说明 |
|---|---|---|
| `--port` | `9000` | 本机监听端口 |
| `--app-key` | 无（必填） | 平台签发的 AppKey，用于比对请求中的 `X-App-Key` |
| `--app-secret` | 无（必填） | 平台签发的 AppSecret，用于派生加密与校验密钥 |
| `--ack-url` | `http://127.0.0.1:18080/identity-api/v1/sync/events/ack` | 平台 ACK 接口地址。<br>• **注意**：本极简示例内置的 `http.c` 仅支持明文 `http://`（适合开发裸进程模式或经本机 HTTP 反代联调）；<br>• **生产/集成环境（接收方自有 HTTP 客户端）**：应配置为 `https://<EIDMP_IP>/identity-api/v1/sync/events/ack`（标准 443 业务口）、`https://<EIDMP_IP>:8758/...`（管理口）或同机 IPC `unix:///var/run/eidmp_backend.sock:/identity-api/v1/sync/events/ack`。<br>*(注：生产环境 Go 后端默认绑定 Unix Domain Socket，TCP 18080 端口不监听)* |
| `--system-id` | `receiver_demo` | 回执中的接收方标识；**对于写时扇出的用户组/受控设备/设备组事件，建议填写与平台登记的 `app_id` 一致的标识** |
| `--seen-file` | `./processed_events.log` | 已处理事件 ID 记录，每行一条；重启后仍能识别重放 |

`Ctrl+C` 退出。执行 `make clean` 清理编译产物。

---

## 3. 平台侧配合登记

1. 打开【接入管理 → LDAP客户端与业务接入】，切到「业务联动系统 (API / 事件推送)」。
2. 点【登记业务联动应用】：
   - **用户与部门事件（`user.*` / `dept.*`）**：系统类型须选「无线控制器 (AC)」（默认单目标路径，目标系统编码固定为 `AC`）。
   - **用户组、受控设备与设备组事件（`group.*` / `device.*` / `device_group.*`）**：平台采用**写时扇出（Fan-out）**，只要应用处于启用状态、配置了目标 IP/端口且精确勾选了对应事件，**任意系统类型（AC / CIS / OA / ERP / CUSTOM）均可独立接收并各自闭环 ACK**，互不阻塞。
3. 「目标 IP」填本示例所在主机地址（例如 `10.0.0.12`），「端口」填本示例的 `--port`（默认 `9000`）；平台自动拼成 `http://10.0.0.12:9000/webhook` 推送。
4. 在「订阅事件」勾选要接收的变动类型（未勾选的事件不会推送）：
   - 人员与组织：`user.created`、`user.updated`、`user.status_changed`、`user.resigned`、`user.deleted`、`dept.created`、`dept.updated`、`dept.deleted`
   - 用户组：`group.created`、`group.updated`、`group.deleted`、`group.members_changed`
   - 受控设备：`device.created`、`device.updated`、`device.status_changed`、`device.deleted`
   - 受控设备组：`device_group.created`、`device_group.updated`、`device_group.deleted`、`device_group.members_changed`
5. 登记成功后，在弹窗里复制 AppKey 与 AppSecret，用上面的命令启动示例。

---

## 4. 联调验证

### 4.1 人员事件联调
在平台【组织与身份】新增一名员工（订阅了 `user.created` 时）：
- 示例终端打印**解密后的完整事件报文**、`event_id`、`event_type`、`object_type`、`object_id`、`object_version` 及 `[用户事件]` 摘要；
- 平台【增量事件与同步 → 增量事务外箱事件 (Outbox)】中该事件由「待确认」变为「已闭环」；
- 若示例未启动或地址填错，事件会进入「异常终止」，失败原因写明连接错误或「未登记事件接收地址」，可在该页面手动重试。

解密后的用户事件报文示例：

```json
{
  "event_id": "evt_7f8a9b1c2d3e",
  "event_type": "user.created",
  "object_type": "user",
  "object_id": "550e8400-e29b-41d4-a716-446655440001",
  "object_version": 1,
  "operation": "CREATE",
  "event_time": 1762700000000,
  "tenant_id": "default",
  "data": {
    "user_id": "550e8400-e29b-41d4-a716-446655440001",
    "username": "zhangsan",
    "display_name": "张三",
    "primary_dept_id": 3,
    "status": 1,
    "mobile": "13800000000",
    "email": "zhangsan@example.com"
  }
}
```

### 4.2 用户组事件联调
在平台【组织与身份】新增/编辑/删除用户组，或通过用户组页面、人员编辑页调整组成员（已勾选 `group.*` 订阅项）：
- 示例终端解密后路由至 `[用户组事件]` 分支，输出 `group_id`、`group_code`、组名、状态与全量 `member_users` 用户名列表；
- `group.members_changed` 携带的是**变更后全量成员**，业务接收方应按 `group_id` 全量覆写本地成员列表并重新评估权限与在线会话策略，不能做增量合并；
- 用户组、受控设备与设备组事件均为写时扇出，多应用登记时每个 `target_system = app_id` 有独立的事件条目与 ACK 闭环。

解密后的用户组成员变更事件示例（`group.members_changed`）：

```json
{
  "event_id": "evt_202612080001",
  "event_type": "group.members_changed",
  "object_type": "group",
  "object_id": "12",
  "object_version": 2,
  "operation": "UPDATE",
  "event_time": 1765180800000,
  "tenant_id": "default",
  "data": {
    "group_id": 12,
    "group_code": "DEV_GRP",
    "group_name": "研发组",
    "description": "研发人员集合",
    "status": 1,
    "member_users": ["zhangsan", "lisi"]
  }
}
```

### 4.3 受控设备与设备组事件联调
在平台【终端与资产】执行新增/修改/停用设备或调整设备组成员（已勾选 `device.*` / `device_group.*` 订阅项）：
- 示例终端解密后自动路由至 `[受控设备事件]` 或 `[设备组事件]` 分支，输出设备 UUID、`fixed_mac`、`aux_macs`、分类、状态及准入动作提示（停用/报废/删除触发撤销固定 MAC 与全部辅助 MAC 准入授权；设备组成员变化提示全量覆写成员列表）；
- `device.updated` 为全量当前值快照，业务接收方应按 `device_uuid` 全量覆写本地记录的固定 MAC 与 `auxiliary_macs` 列表（不要做增量合并，以免遗留已移除的伪随机 MAC）；
- 若同时登记了多个订阅设备事件的应用，平台【增量事件与同步】中可看到每个 `target_system = app_id` 拥有独立的事件条目与 ACK 闭环。

解密后的受控设备状态切换事件示例（`device.status_changed`）：

```json
{
  "event_id": "evt_202611270001",
  "event_type": "device.status_changed",
  "object_type": "device",
  "object_id": "DEV-0001",
  "object_version": 3,
  "operation": "STATUS_CHANGE",
  "event_time": 1764208800000,
  "tenant_id": "default",
  "data": {
    "device_uuid": "DEV-0001",
    "device_name": "AP-001",
    "category_code": "NETWORK.AP",
    "category_path": "/1/3/",
    "os_name": "OTHER:厂商定制系统",
    "manufacturer": "华为",
    "product_model": "AP4050DN-E",
    "serial_number": "SN123456",
    "mac_address": "aa:bb:cc:dd:ee:ff",
    "auxiliary_macs": ["02:11:22:33:44:55", "02:11:22:33:44:66"],
    "dept_id": 12,
    "owner_user_id": "550e8400-e29b-41d4-a716-446655440001",
    "ownership_type": "COMPANY",
    "status": "DISABLED",
    "groups": ["HQ_AP"]
  }
}
```

解密后的设备组成员变更事件示例（`device_group.members_changed`）：

```json
{
  "event_id": "evt_202611270002",
  "event_type": "device_group.members_changed",
  "object_type": "device_group",
  "object_id": "HQ_AP",
  "object_version": 2,
  "operation": "UPDATE",
  "event_time": 1764208810000,
  "tenant_id": "default",
  "data": {
    "group_code": "HQ_AP",
    "group_name": "总部无线AP组",
    "description": "办公区无线接入点设备集合",
    "status": 1,
    "member_device_uuids": ["DEV-0001", "DEV-0002"]
  }
}
```

> **受控设备全量基线校准与人员关联提示：** 平台 `GET /identity-api/v1/sync/full` 仅导出人员/部门/用户组，**不扩展受控设备数据**。下游系统首次全量拉取或对账受控设备与设备组时，请直连平台 OpenLDAP 检索 `ou=Devices` 与 `ou=DeviceGroups`（C 语言 SDK 见 `src/client-c`），并过滤空组占位 DN `cn=admin,<root_dn>`；断网补漏可按 `object_type=device` / `device_group` 及 `target_system=<app_id>` 调用游标补拉接口 `GET /identity-api/v1/sync/events/cursor`。此外，事件中的 `user_id` 与 `owner_user_id` 均为平台人员主键 UUID，分别与 OpenLDAP 用户条目的 `eidmpUserID`（`eidmpUser` 辅助类）及受控设备条目的 `eidmpOwnerUserID` 严格对应，可在目录侧直接双向反查。

### 4.4 离线跨语言互通自检
**不启动平台也能自检跨语言互通**：后端单元测试会输出一条固定密文向量，可直接用 curl 发给本示例：

```bash
cd src/backend
go test ./internal/infra/crypto/... -run TestWebhookCipherKnownVector -count=1 -v
# 取输出中的 VECTOR={...}，把花括号内容作为请求体发送
```

该向量使用的 AppSecret 为 `vector_secret_0123456789abcdef`，AppKey 为 `ak_test_demo`。

---

## 5. 代码结构

| 文件 | 职责 |
|---|---|
| `receiver.h` | 配置、请求与密文封装结构、模块接口 |
| `main.c` | 参数解析、接收主循环、幂等记录落盘、按对象类型（用户/部门/用户组/受控设备/设备组）分发打印、构造并上报 ACK |
| `http.c` | 监听端口、解析 HTTP 请求头与正文、返回响应、发送 ACK 请求 |
| `cipher.c` | 子密钥派生、HmacSM3 校验、SM4-CBC 解密与 PKCS7 校验 |

---

## 6. 示例边界（接入生产系统时必须替换）

- **网络层：** 示例只监听 IPv4 明文 HTTP，ACK 也只支持 `http://` 内网地址。报文体已加密，但仍建议把服务置于内网/VPN 之后，并限制来源 IP 为平台出口地址；需要链路级加密时由反向代理终止 TLS，或改用支持 HTTPS / Unix Socket 的 HTTP 客户端。
- **并发：** 单线程逐个处理请求，不适合高频事件；生产需接入自身服务的线程池或事件循环。
- **幂等：** 已用文件持久化 `event_id`，但内存表最多保留 1024 条、文件不做滚动清理；生产应落库并按 `object_type + object_id` 持久化已处理版本号（用户组主键为 `group_id` 字符串，受控设备主键为大写 `device_uuid`，设备组主键为大写 `group_code`）。
- **密钥轮换：** AppSecret 轮换时双方必须同步更新，轮换期间在途报文会校验失败；生产需要密钥版本标识与过渡期双密钥。
- **重放：** 本方案没有时间戳/随机数防重放，同一条合法密文被原样重发时，完全依赖 `event_id` 幂等记录拦截，因此该记录必须可靠持久化。
- **版本比较：** 示例只打印 `object_version`，未做「旧版本不得覆盖新版本」判断；生产需按对象保存并比较版本号。
- **JSON 解析：** 示例只轻量读取扁平字符串、整数与简单数组字面量；生产应使用成熟 JSON 库（如 cJSON / jansson）解析完整 `data`。
- **业务处理：** 示例把「处理」简化为打印动作提示。真实系统需在 ACK 之前完成本地身份/设备数据落地及策略生效，否则不应返回成功回执。
