# cis-migrate 数据库迁移工具

## 1. 工具用途

`cis-migrate` 是 CIS 提供的独立数据库结构迁移命令行工具，不是 CIS 常驻服务，也不负责启动 HTTP 服务或签发证书。

它用于：

- 首次部署时初始化 MariaDB 数据库结构；
- CIS 升级时按迁移脚本顺序更新数据库结构；
- 查询当前数据库结构版本。

工具通过 MariaDB Unix Socket 连接数据库。执行迁移时必须提供迁移脚本目录；查询版本时不需要迁移脚本目录。

## 2. 数据库连接配置

工具从以下环境变量读取连接参数：

| 环境变量 | 含义 | 示例 |
|---|---|---|
| `CIS_DB_SOCKET` | MariaDB Unix Socket 路径 | `/run/mysqld/mysqld.sock` |
| `CIS_DB_NAME` | 数据库名称 | `certservers` |
| `CIS_DB_USER` | 数据库用户名 | `certservers` |
| `CIS_DB_PASSWORD` | MariaDB 用户密码 | 从受限权限的密码文件读取 |
| `CIS_MIGRATIONS_DIR` | 迁移脚本目录；也可通过命令行参数指定 | `./migrations` |

其中，`CIS_DB_PASSWORD` 是 **MariaDB 账户连接密码**，不是数据库落盘加密密钥，也不是 CIS 在线保护密钥。不要把密码直接写入脚本、提交到代码仓库或放进命令行参数。

当前主配置示例使用 `/etc/cis/db-password` 保存数据库账户密码文件。部署时应限制该文件仅 CIS 服务账户或专用部署账户可读。运行迁移工具的账户必须能够安全读取该密码文件。

## 3. 命令行参数

```text
cis-migrate [--status] [--migrations DIR]
```

| 参数 | 说明 |
|---|---|
| `--help` | 显示帮助信息 |
| `--status` | 只查询当前数据库结构版本，不执行迁移 |
| `--migrations DIR` | 指定 SQL 迁移脚本目录；迁移模式下必需 |

未指定 `--status` 时，工具执行迁移，将数据库升级到迁移目录中可用的最新结构版本。

## 4. 使用示例

以下示例假设：

- 数据库 Socket 为 `/run/mysqld/mysqld.sock`；
- 数据库名称和用户名均为 `certservers`；
- 数据库密码保存在 `/etc/cis/db-password`；
- 当前工作目录为源码仓库根目录，迁移脚本位于 `migrations/`。

先在当前 Shell 中加载连接环境变量：

```bash
export CIS_DB_SOCKET=/run/mysqld/mysqld.sock
export CIS_DB_NAME=certservers
export CIS_DB_USER=certservers
export CIS_DB_PASSWORD="$(cat /etc/cis/db-password)"
```

> 请确保密码文件权限正确。不要使用带有真实密码的命令示例，也不要将加载密码的 Shell 命令保存到共享脚本或日志中。执行完成后可运行 `unset CIS_DB_PASSWORD` 清除当前 Shell 环境中的变量。

### 4.1 查看帮助

```bash
./build/cis-migrate --help
```

如果已安装到系统 PATH，也可以直接执行：

```bash
cis-migrate --help
```

### 4.2 查询数据库结构版本

```bash
./build/cis-migrate --status
```

如果数据库尚未初始化，工具会提示：

```text
Database schema has not been initialized.
```

如果已初始化，则输出当前结构版本，例如：

```text
Database schema version: 17
```

版本号以实际数据库记录为准，上述数字仅用于说明输出格式。

### 4.3 首次初始化或执行数据库升级

在仓库根目录执行：

```bash
./build/cis-migrate --migrations ./migrations
```

也可以通过环境变量指定迁移目录：

```bash
export CIS_MIGRATIONS_DIR=./migrations
./build/cis-migrate
```

执行成功时会输出：

```text
Database schema is up to date (version=17).
```

输出版本号以实际执行结果为准。

### 4.4 使用安装后的可执行文件

如果部署流程已将工具安装到 PATH，并且迁移脚本已安装到确定目录，可按实际安装路径执行，例如：

```bash
cis-migrate --migrations /usr/share/cis/migrations
```

这里的迁移脚本安装路径应以项目实际安装规则为准；若尚未安装迁移脚本，请从受信任的同版本发布包或源码部署目录指定其真实路径，不要使用不存在的目录。

## 5. 退出码

| 退出码 | 含义 |
|---|---|
| `0` | 操作成功 |
| `1` | 数据库连接、查询、迁移或关闭连接等运行失败 |
| `2` | 命令行参数错误或缺少必需配置 |

部署脚本应检查退出码；迁移失败时应停止后续服务升级步骤，并保留错误信息供排查。

## 6. 执行注意事项

1. 执行迁移前先备份数据库，并确认备份可恢复。
2. 首次初始化前确认目标数据库和账户已由 MariaDB 管理员创建，并授予所需权限。
3. 升级前确认迁移脚本与当前 CIS 发布版本匹配。
4. 同一数据库不要并发运行多个迁移进程。
5. `--status` 只查询结构版本，不会修复或升级数据库。
6. 不要通过修改迁移历史记录的方式跳过迁移；发现版本不一致时先检查数据库和迁移脚本。
7. 迁移工具不会自动创建 MariaDB 用户、数据库实例，也不会配置数据库落盘加密。

## 7. 关于数据库密码与落盘加密

需要区分三类凭据：

- **MariaDB 账户密码**：本工具通过 `CIS_DB_PASSWORD` 读取，用于连接数据库；CIS 主配置示例中的文件路径为 `/etc/cis/db-password`。
- **CIS 在线保护密钥**：当前密钥管理设计使用 systemd 加密凭据，凭据名称为 `cis-online-protection-key`，用于保护软件模式下的业务私钥材料；它不是 MariaDB 账户密码。
- **数据库落盘加密密钥**：MariaDB InnoDB 表空间、Redo Log、临时表空间及 Binlog 的底层加密需要 MariaDB 密钥管理插件及其独立密钥来源。该密钥不由 `cis-migrate` 设置，也不能用上述两个密码代替。目标银河麒麟 MariaDB 10.3.39 的插件、变量和恢复流程尚需按项目安全设计在实体机验证；在验证并完成配置前，不应宣称数据库底层落盘加密已启用。

此外，CIS 敏感数据应用层加密使用独立的数据加密密钥（DEK）、密钥加密密钥（KEK）和 HMAC 检索密钥。它们与数据库账户密码、业务私钥保护密钥及数据库 TDE 密钥相互隔离。具体设计见：

- `docs/04-技术设计/16-敏感数据加密与密钥保护设计.md`
- `docs/04-技术设计/37-密码服务与密钥管理实现说明.md`
