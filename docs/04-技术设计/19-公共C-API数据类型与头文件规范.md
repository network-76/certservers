# 公共 C API 数据类型与头文件规范

- 文档编号：TECH-ARCH-003
- 版本：V1.0
- 状态：首期公共接口设计基线
- 适用范围：CIS 全部 C 模块的公共头文件、跨模块函数接口和公共数据结构
- 关联文档：[系统架构设计](00-系统架构设计.md)、[模块接口与依赖关系设计](17-模块接口与依赖关系设计.md)、[C 语言工程结构与通用组件复用规范](18-C语言工程结构与通用组件复用规范.md)、[API 接口契约与错误码规范](10-API接口契约与错误码规范.md)、[数据库实体关系与核心数据模型设计](09-数据库实体关系与核心数据模型设计.md)、[数据库访问公共接口设计](20-数据库访问公共接口设计.md)

---

## 1. 目标与适用原则

本规范冻结 CIS 首期跨模块公共 C API 的基础类型、错误处理、内存所有权、时间与标识、事务句柄和头文件组织方式。

公共 API 是模块之间的稳定契约。它应做到：

1. 类型宽度和含义明确，不受 CPU 架构、编译器默认类型宽度影响；
2. 输入输出长度明确，不依赖隐式字符串终止符；
3. 对象创建、借用、释放和生命周期明确；
4. 错误码稳定，不把底层库错误直接泄露给业务模块；
5. 不暴露 MariaDB、铜锁、SDF、LDAP 等第三方实现类型；
6. 能够在 Debian 13 x86_64 和麒麟 V10 ARM64 上保持一致语义。

公共 API 只定义跨模块稳定契约。模块内部可使用更合适的私有结构，但不得把私有结构指针作为公共接口参数或返回值。

## 2. 基础类型基线

### 2.1 整数与布尔类型

公共头文件必须包含标准固定宽度整数类型：

- `<stdint.h>`：`uint8_t`、`uint16_t`、`uint32_t`、`uint64_t`、`int64_t`；
- `<stdbool.h>`：`bool`；
- `<stddef.h>`：`size_t`。

禁止在公共 ABI 中使用以下类型表达固定宽度字段：

- `long`、`unsigned long`；
- 编译器或平台相关的枚举底层宽度；
- 未明确宽度的位域；
- 将指针强制转换为整数保存的 ID。

公共枚举只用于同一版本程序内的函数参数和返回值，不直接作为数据库或持久化协议的稳定编码。需要持久化的枚举值必须使用明确的业务字符串或明确宽度整数编码，并由映射表统一管理。

### 2.2 CIS 内部对象 ID

首期统一采用：

```c
typedef uint64_t cis_id_t;
```

约定：

- 对应数据库的 `BIGINT UNSIGNED`；
- `0` 为无效/未分配值，不得作为有效对象 ID；
- ID 在 CIS 实例内唯一，创建后不可改变；
- 已销毁或已删除对象的 ID 不得重新分配；
- 不得通过 `long`、`size_t` 或指针类型传递；
- 输出 ID 前必须确认数据库写入已成功；失败时输出为 `0`。

不同业务对象可以使用同一底层 `cis_id_t`，但接口字段名必须表达对象类型，例如 `application_id`、`certificate_id`、`task_id`。禁止仅凭一个数值 ID 推断对象类型。

### 2.3 外部业务编号

对外业务编号使用字符串，不使用内部数据库 ID。建议统一使用只读视图传入：

```c
typedef struct {
    const char *data;
    size_t len;
} cis_str_view_t;

typedef struct {
    const uint8_t *data;
    size_t len;
} cis_bytes_view_t;
```

业务编号生成规则由相应领域模块定义。公共层不规定所有编号采用同一前缀或长度，但必须满足：

- 唯一且不可变；
- 有明确最大长度；
- 只使用约定字符集；
- 不包含秘密或可推导敏感信息；
- API 序列化时保持字符串类型。

### 2.4 请求 ID、关联 ID 和幂等键

请求追踪标识不使用数据库对象 ID。首期统一使用 128 位随机值：

```c
typedef struct {
    uint8_t bytes[16];
} cis_uuid_t;

typedef cis_uuid_t cis_request_id_t;
typedef cis_uuid_t cis_correlation_id_t;

typedef struct {
    uint8_t bytes[16];
} cis_key_id_t;
```

约定：

- 由密码学安全随机源生成；
- 不得使用 `rand()`、当前时间或进程计数器单独生成；
- 日志和 API 展示采用统一 UUID 文本格式；
- 数据库可使用 `BINARY(16)` 保存；
- 幂等键是独立的业务输入，不等同于 request_id；必须绑定调用主体、操作类型和请求摘要；
- 同一个业务操作重试时应复用幂等键，但每次 HTTP 请求可以有新的 request_id。

KEY-ID 使用独立的 128 位随机标识类型 `cis_key_id_t`，不得复用普通 `cis_id_t`。它全局唯一、销毁后不复用；其文本展示格式由密钥管理模块统一定义。KEY-ID 不是 SDF 设备内部密钥索引，设备索引只能作为密码服务私有映射保存。

### 2.5 版本号

对象并发版本统一采用：

```c
typedef uint64_t cis_version_t;
```

版本从 1 开始递增，0 表示无效/未初始化。版本号用于乐观并发控制，不得用更新时间代替版本号。

### 2.6 时间戳

公共绝对时间统一采用：

```c
typedef int64_t cis_timestamp_t; /* UTC Unix milliseconds */
```

规则：

- 单位固定为毫秒，纪元为 1970-01-01T00:00:00Z；
- 数据库统一按 UTC 存储和读取；
- API 层转换为 RFC 3339 带时区字符串；
- 不使用本地时区时间作为内部业务事实；
- 时间戳为 0 表示未设置，不表示 Unix epoch；
- 必须检查毫秒换算和加减运算溢出。

超时、耗时、租约倒计时不得依赖系统墙上时钟。应使用单调时钟接口，例如 `cis_monotonic_now_ns()` 返回单调纳秒值；单调时钟值只用于进程内间隔计算，不持久化、不对外展示。

## 3. 字符串与二进制数据类型

### 3.1 只读字符串视图

```c
typedef struct {
    const char *data;
    size_t len;
} cis_str_view_t;
```

语义：

- 借用调用方内存，不拥有内存；
- `len` 是有效字节数，不包含结尾 NUL；
- `data` 在 `len > 0` 时不得为 NULL；
- 不保证 `data[len]` 存在或为 NUL；
- 被调用函数不得修改或释放；
- 仅在当前同步调用期间有效，除非接口明确声明会复制数据。

所有字符串必须明确编码。默认文本编码为 UTF-8；二进制内容不得伪装成字符串。

### 3.2 可写缓冲区

```c
typedef struct {
    char *data;
    size_t capacity;
    size_t len;
} cis_mut_str_t;

typedef struct {
    uint8_t *data;
    size_t capacity;
    size_t len;
} cis_mut_bytes_t;
```

语义：

- 内存由调用方分配并持有；
- `capacity` 是总容量；
- `len` 是当前有效字节数；
- 字符串缓冲区需要 NUL 终止时，容量必须包含终止符空间；
- 函数必须检查容量，不能静默截断；
- 容量不足返回 `CIS_ERR_BUFFER_TOO_SMALL`，并按接口约定返回所需容量；
- 输出失败时，`len` 必须清零或按接口文档明确说明，不允许留下看似有效的半成品。

### 3.3 所有权字符串和字节对象

只有确实需要跨调用返回可变长度数据时才使用拥有型对象：

```c
typedef struct {
    char *data;
    size_t len;
    size_t capacity;
} cis_string_t;

typedef struct {
    uint8_t *data;
    size_t len;
    size_t capacity;
} cis_bytes_t;
```

约定：

- 由创建它的模块分配和释放；
- 只能调用对应模块提供的 destroy/free 函数释放；
- 不得直接调用系统 `free()` 释放其他模块返回的对象；
- 释放函数必须接受 NULL；
- 释放后对象重置为全零状态；
- 需要存储敏感数据时，使用专门的敏感缓冲区类型和安全清零流程，不能仅依赖普通 `cis_bytes_t`。

除非有明确跨调用生命周期需求，优先采用“调用方提供缓冲区”或“同步借用视图”，避免大量分配和释放函数。

### 3.4 输入参数规则

所有公共函数对字符串和字节输入必须同时检查：

- 指针与长度关系；
- 最大允许长度；
- UTF-8 或协议规定的编码有效性；
- 是否允许空值；
- 是否允许嵌入 NUL；
- 是否需要规范化。

不得仅调用 `strlen()` 判断外部输入长度。对数据库字段、证书扩展和网络协议字段必须使用明确长度。

## 4. 错误码与统一错误对象

### 4.1 统一状态码

首期定义以下稳定内部状态码：

```c
typedef int32_t cis_status_t;

enum {
    CIS_OK = 0,
    CIS_ERR_INVALID_ARGUMENT = 1,
    CIS_ERR_NOT_FOUND = 2,
    CIS_ERR_PERMISSION_DENIED = 3,
    CIS_ERR_CONFLICT = 4,
    CIS_ERR_INVALID_STATE = 5,
    CIS_ERR_DEPENDENCY_UNAVAILABLE = 6,
    CIS_ERR_TIMEOUT = 7,
    CIS_ERR_RETRYABLE = 8,
    CIS_ERR_INTEGRITY = 9,
    CIS_ERR_BUFFER_TOO_SMALL = 10,
    CIS_ERR_UNSUPPORTED = 11,
    CIS_ERR_CANCELLED = 12,
    CIS_ERR_RESOURCE_EXHAUSTED = 13,
    CIS_ERR_OUTCOME_UNKNOWN = 14,
    CIS_ERR_INTERNAL = 1000
};
```

要求：

- 成功只能返回 `CIS_OK`；
- 非成功状态不得被当作成功继续处理；
- 新增状态码只追加，不重排或复用已有数值；
- 内部状态码与 HTTP 状态码、API 错误码分离；
- 对外 API 错误映射集中维护，业务模块不自行映射 HTTP 状态码。

### 4.2 结构化错误对象

错误对象不包含动态字符串指针，避免错误本身产生生命周期问题：

```c
#define CIS_ERROR_KEY_MAX 64
#define CIS_ERROR_FIELD_MAX 64

typedef struct {
    cis_status_t code;
    uint32_t detail_code;
    uint8_t retryable; /* 0=false, 1=true */
    char message_key[CIS_ERROR_KEY_MAX];
    char field[CIS_ERROR_FIELD_MAX];
} cis_error_t;
```

约定：

- `message_key` 是稳定消息键，不直接存放敏感错误文本；
- `detail_code` 是模块内部稳定子错误码；
- `field` 仅用于安全的字段定位，例如 `subject_alt_name`；
- 不允许放入 SQL 原文、文件路径、堆栈、密码设备细节或任何秘密；
- 错误对象由调用方提供并持有；
- 每次调用开始时清零错误对象；成功时错误对象为全零状态；
- 对于不需要详细错误的调用方，允许传 NULL。

公共函数统一采用返回状态码、可选错误输出参数的形式：

```c
cis_status_t cis_example_get(
    cis_id_t object_id,
    cis_example_t *out_value,
    cis_error_t *out_error
);
```

禁止以全局变量保存“最后一次错误”，也禁止通过日志文本判断程序分支。

### 4.3 错误分类与重试

`retryable` 表示相同操作在满足条件后可能成功，不代表调用方可以立即无限重试。是否重试、退避间隔、最大次数和 UNKNOWN 核实必须遵循后台任务规范。

数据完整性错误、权限拒绝、参数错误和明确业务冲突不得自动重试。

## 5. 对象引用和句柄

### 5.1 轻量对象引用

跨模块引用业务对象时，使用明确类型的 ID 和版本，不传数据库行指针：

```c
typedef struct {
    cis_id_t id;
    cis_version_t version;
} cis_object_ref_t;

typedef struct {
    cis_id_t application_id;
    cis_version_t version;
} cis_application_ref_t;

typedef struct {
    cis_id_t certificate_id;
    cis_version_t version;
} cis_certificate_ref_t;

typedef struct {
    cis_id_t task_id;
} cis_task_ref_t;
```

对象类型由专用结构体字段表达。通用 `cis_object_ref_t` 只有在调用接口同时明确对象类型时才可使用。

### 5.2 不透明句柄

需要封装内部资源的模块使用不透明句柄：

```c
typedef struct cis_db cis_db_t;
typedef struct cis_db_txn cis_db_txn_t;
typedef struct cis_crypto_context cis_crypto_context_t;
typedef struct cis_storage_object cis_storage_object_t;
```

公共头文件只声明句柄，不定义内部字段。句柄只能由所属模块创建、操作和销毁。

禁止在公共头文件中暴露：
- MariaDB `MYSQL`、`MYSQL_STMT` 等类型；
- 铜锁/OpenSSL 具体上下文和密钥对象；
- SDF 设备、会话和密钥句柄；
- LDAP SDK 连接和条目结构；
- 文件描述符以外的第三方私有对象结构。

文件描述符若跨模块传递，必须明确其借用/转移所有权和关闭责任；默认不跨模块裸传。

## 6. 内存所有权与生命周期规则

跨模块函数统一遵守以下规则：

| 参数/返回类型 | 默认所有权 | 生命周期 |
|---|---|---|
| `const T *` 输入对象 | 调用方拥有，被调用方借用 | 当前同步调用 |
| `cis_str_view_t` | 调用方拥有，被调用方借用 | 当前同步调用 |
| `cis_mut_bytes_t` / `cis_mut_str_t` | 调用方拥有 | 调用期间写入 |
| 拥有型输出对象 | 创建模块拥有并负责释放 | 直到调用配套 destroy |
| 不透明句柄 | 创建模块拥有 | 直到所属模块销毁 |
| 事务句柄借用参数 | 应用用例拥有 | 当前事务范围 |
| 异步任务参数 | 任务持久化后由任务系统拥有其副本 | 任务生命周期 |

额外约束：

1. 异步任务不得保存 HTTP 请求体、栈变量或临时字符串的指针，必须复制为持久化数据或任务专属对象。
2. 缓存不得保存调用方短生命周期内存。
3. 任何跨线程共享对象必须明确线程安全和引用计数/锁策略。
4. 对象销毁后，所有借用指针立即失效。
5. 公共 API 不采用隐式引用计数；如确需共享生命周期，必须设计显式 retain/release 接口并说明线程安全。
6. 每个拥有型对象的释放函数都必须可重复安全调用，或明确要求只能调用一次；首期优先设计为释放后清零、NULL 安全。

## 7. 输出参数和失败语义

公共 API 必须统一失败时的输出状态：

- 所有输出指针参数在函数入口处检查；
- 在执行可能失败的操作前，将输出对象初始化为无效状态；
- 函数失败时不得返回部分有效对象，除非接口明确支持部分结果；
- 输出结构体在成功返回前完成全部字段初始化；
- 缓冲区不足不得截断内容；
- 错误对象与业务输出对象分离；
- 对于需要返回部分结果的批量查询，必须使用显式逐项状态结构，不能依赖“函数整体成功但部分字段为空”的隐式约定。

示例：

```c
cis_status_t cis_application_get(
    cis_id_t application_id,
    cis_application_t *out_application,
    cis_error_t *out_error
)
{
    if (out_application == NULL) {
        return CIS_ERR_INVALID_ARGUMENT;
    }

    memset(out_application, 0, sizeof(*out_application));
    if (out_error != NULL) {
        memset(out_error, 0, sizeof(*out_error));
    }

    /* 查询和构造对象；失败时保持输出对象无效。 */
    return CIS_OK;
}
```

示例仅表达契约；实际实现必须填充真实错误和业务逻辑。

## 8. 事务句柄公共规范

### 8.1 所有权

数据库事务句柄由应用用例创建并拥有：

- 应用用例调用 begin；
- 将事务句柄以借用方式传递给领域服务和 repository；
- 只有创建事务的应用用例可以 commit 或 rollback；
- 事务结束后由创建者 destroy；
- 被调用模块不得保存事务句柄到全局变量、缓存或后台任务；
- 事务句柄不得跨线程使用。

数据库连接句柄和 SQL statement 句柄属于数据库基础设施内部，不对领域模块开放。

### 8.2 建议接口

```c
typedef struct cis_db cis_db_t;
typedef struct cis_db_txn cis_db_txn_t;

typedef struct {
    uint8_t read_only;
} cis_db_txn_options_t;

cis_status_t cis_db_txn_begin(
    cis_db_t *db,
    const cis_db_txn_options_t *options,
    cis_db_txn_t **out_txn,
    cis_error_t *out_error
);

cis_status_t cis_db_txn_commit(
    cis_db_txn_t *txn,
    cis_error_t *out_error
);

cis_status_t cis_db_txn_rollback(
    cis_db_txn_t *txn,
    cis_error_t *out_error
);

void cis_db_txn_destroy(cis_db_txn_t *txn);
```

其中 `cis_db_t` 是不透明的数据库连接池管理句柄，由应用启动上下文持有；`cis_db_txn_options_t` 首期只提供只读标志。完整连接池、预处理语句、参数绑定和结果读取接口以[数据库访问公共接口设计](20-数据库访问公共接口设计.md)为准。业务模块只接触事务句柄，不应自行取得数据库连接。

### 8.3 事务状态

事务内部至少有 ACTIVE、COMMITTED、ROLLED_BACK、FAILED 状态：

- 只有 ACTIVE 可以执行 SQL；
- commit 成功后不可再次 commit 或 rollback；
- rollback 成功后不可再次 commit；
- commit 结果不确定时，必须由数据库适配层返回明确的连接/事务不确定错误；应用不得把它当作确定回滚；
- destroy 负责释放本地资源，不等价于 commit；
- 若 ACTIVE 状态下 destroy，数据库适配器必须执行尽力回滚并记录异常，调用方仍必须显式处理事务结束。

首期不支持嵌套事务。多个领域模块参与同一用例时，统一借用应用层创建的同一个事务句柄。

## 9. 公共头文件组织规范

### 9.1 目录结构

```text
include/certservers/
├── common/
│   ├── types.h
│   ├── status.h
│   ├── error.h
│   ├── string.h
│   ├── bytes.h
│   ├── time.h
│   ├── id.h
│   └── context.h
├── db/
│   └── transaction.h
├── auth/
│   └── authorization.h
├── directory/
│   └── directory.h
├── application/
│   └── application.h
├── issuance/
│   └── issuance.h
├── key/
│   └── key.h
├── crypto/
│   └── crypto.h
├── certificate/
│   └── certificate.h
├── status/
│   └── status_service.h
├── task/
│   └── task.h
└── storage/
    └── storage.h
```

现有 `include/certservers` 根目录继续沿用。模块私有头文件放在 `src/<module>/internal/`，不安装、不对其他模块开放。

### 9.2 头文件要求

- 使用 include guard，命名包含项目、模块和文件名；
- 只包含本头文件实际需要的标准头文件；
- 能使用前置声明时，不包含完整依赖头文件；
- 公共头文件不得包含第三方 SDK 头文件；
- 公共结构体字段顺序和含义一经发布不得随意修改；
- 不在公共头文件中定义非 static 全局变量；
- 函数声明必须有明确参数名和 const 修饰；
- 每个公共函数注释说明线程安全、超时、所有权、失败输出语义；
- 不把内部实现函数导出为公共 API。

### 9.3 命名规则

- 类型：`cis_<name>_t`；
- 函数：`cis_<module>_<verb>_<object>()`；
- 常量/宏：`CIS_<NAME>`；
- 枚举值：`CIS_<DOMAIN>_<VALUE>` 或按统一状态码命名；
- 私有函数可使用模块前缀，但不进入公共头文件；
- 避免过度缩写，业务术语与文档保持一致。

### 9.4 公共头文件稳定性

公共接口修改应视为模块契约变更：

- 新增可选字段或函数优先采用兼容方式；
- 删除、重命名、改变字段语义或内存所有权属于破坏性变更；
- 所有调用方和契约测试必须同步更新；
- 不允许通过条件编译让同一公共结构在不同平台具有不同布局；
- 不在公共结构中使用编译器特定 packed 布局；
- 如需网络/磁盘持久化格式，必须独立定义序列化格式，不直接 dump C 结构体内存。

## 10. 线程安全和超时约定

- 公共 API 默认不保证同一对象可被多个线程并发修改；
- 只读查询只有在对象和依赖明确支持时才允许并发；
- 模块服务实例的线程安全策略必须在对应接口文档中声明；
- 不允许用全局“当前请求上下文”或线程局部变量隐式传递 actor/request_id；
- 请求上下文通过显式参数传递；
- 网络、LDAP、密码设备和文件 I/O 必须有超时或可取消机制；
- 超时不等于操作未发生。密钥生成、签名、备份恢复等外部副作用超时后必须进入既定 UNKNOWN 核实流程。

## 11. 公共接口示例

以下示例用于说明头文件风格。首批公共基础头文件已按本规范创建，包含 common/types.h、status.h、error.h、string.h、bytes.h、time.h 和 id.h；其他模块接口及请求上下文头文件仍待对应设计完成后再创建。

```c
#ifndef CERTSERVERS_COMMON_TYPES_H
#define CERTSERVERS_COMMON_TYPES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h> /* 仅示例实现使用 memset；纯类型头文件不需要此头文件 */

typedef uint64_t cis_id_t;
typedef uint64_t cis_version_t;
typedef int64_t cis_timestamp_t;

typedef struct {
    uint8_t bytes[16];
} cis_uuid_t;

typedef cis_uuid_t cis_request_id_t;
typedef cis_uuid_t cis_correlation_id_t;

typedef struct {
    uint8_t bytes[16];
} cis_key_id_t;

typedef struct {
    const char *data;
    size_t len;
} cis_str_view_t;

typedef struct {
    const uint8_t *data;
    size_t len;
} cis_bytes_view_t;

#endif
```

```c
#ifndef CERTSERVERS_COMMON_STATUS_H
#define CERTSERVERS_COMMON_STATUS_H

typedef int32_t cis_status_t;

enum {
    CIS_OK = 0,
    CIS_ERR_INVALID_ARGUMENT = 1,
    CIS_ERR_NOT_FOUND = 2,
    CIS_ERR_PERMISSION_DENIED = 3,
    CIS_ERR_CONFLICT = 4,
    CIS_ERR_INVALID_STATE = 5,
    CIS_ERR_DEPENDENCY_UNAVAILABLE = 6,
    CIS_ERR_TIMEOUT = 7,
    CIS_ERR_RETRYABLE = 8,
    CIS_ERR_INTEGRITY = 9,
    CIS_ERR_BUFFER_TOO_SMALL = 10,
    CIS_ERR_UNSUPPORTED = 11,
    CIS_ERR_CANCELLED = 12,
    CIS_ERR_RESOURCE_EXHAUSTED = 13,
    CIS_ERR_INTERNAL = 1000
};

#endif
```

公共头文件必须能够单独包含并通过编译。当前 CMake 已建立独立翻译单元编译检查目标，分别包含首批七个公共头文件；CI 执行结果仍需以工作流实际运行状态为准。

## 12. 首期冻结项与后续可扩展项

### 12.1 首期冻结

以下内容作为首期公共 API 基线：

- 内部 ID：`uint64_t`，0 无效；
- 版本号：`uint64_t`；
- 时间戳：`int64_t` UTC Unix 毫秒；
- UUID：16 字节；
- 字符串/字节视图：指针加长度；
- 错误返回：`cis_status_t` + 可选 `cis_error_t`；
- 动态输出：明确创建模块和配套释放函数；
- 事务：不透明句柄，由应用用例独占提交/回滚；
- 公共头文件：只暴露跨模块契约，不暴露第三方实现类型。

### 12.2 后续按需扩展

以下内容暂不建设复杂框架，待具体模块需要时再增加：

- 通用引用计数对象系统；
- 跨线程异步 Future/Promise；
- 通用事件总线；
- 运行时 ABI 插件加载器；
- 通用序列化对象反射；
- 通用内存池和对象池。

不得为了“可能将来会用”提前引入上述复杂机制。

## 13. 验收清单

- [ ] 公共整数类型使用固定宽度类型，无平台相关 `long`。
- [ ] 内部对象 ID、业务编号、UUID、版本号和时间戳语义清晰。
- [ ] 时间统一为 UTC Unix 毫秒，耗时使用单调时钟。
- [ ] 字符串和字节接口显式传递长度。
- [ ] 动态对象创建者与释放者一致。
- [ ] 公共 API 失败时输出参数状态确定。
- [ ] 错误对象不包含动态字符串指针或敏感内部细节。
- [ ] 数据库、密码引擎、SDF、LDAP 私有类型不出现在公共头文件。
- [ ] 事务句柄只能由应用用例提交/回滚，不跨线程。
- [ ] 每个公共头文件可以独立包含和编译。
- [ ] x86_64 与 ARM64 的公共类型宽度和结构布局一致。
- [ ] 公共接口契约测试覆盖内存所有权、边界长度、错误和失败输出。
