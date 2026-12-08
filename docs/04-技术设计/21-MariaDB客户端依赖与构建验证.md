# MariaDB 客户端依赖与构建验证

- 文档编号：TECH-DB-002
- 版本：V1.0
- 状态：构建依赖基线
- 关联文档：[数据库访问公共接口设计](20-数据库访问公共接口设计.md)

## 1. Server 与 Connector/C 的区别

MariaDB Server 和 MariaDB Connector/C 是两个独立组件：

- MariaDB Server：数据库服务端进程，负责数据存储、SQL 执行和事务。
- MariaDB Connector/C：C 应用程序使用的客户端开发库，提供连接、语句和结果集 API。
- `libmariadb-dev`：Debian 系发行版中提供 Connector/C 头文件、链接库和 pkg-config 元数据的开发包。

麒麟 V10 软件仓库中的 MariaDB Server 10.3.39 版本，不代表 Connector/C 的版本也必须是 10.3.39。构建时应检查系统实际提供的 Connector/C 开发包、头文件和 ABI；运行时则应确认动态链接库可用。

## 2. Debian 13 构建依赖

Debian 13 CI 安装：

```sh
apt-get install -y --no-install-recommends pkg-config libmariadb-dev
```

CMake 通过 pkg-config 查找 `libmariadb`：

```cmake
find_package(PkgConfig REQUIRED)
pkg_check_modules(MARIADB REQUIRED IMPORTED_TARGET libmariadb)
```

数据库适配器的私有实现可以包含 Connector/C 头文件并链接 `PkgConfig::MARIADB`。公共头文件不得暴露 Connector/C 类型。

## 3. 当前构建检查

`tests/integration/mariadb_connector_smoke.c` 当前只验证：

1. Connector/C 头文件可被编译器找到；
2. CMake 能通过 pkg-config 找到并链接客户端库；
3. `mysql_init()` 和 `mysql_close()` 可正常调用；
4. 客户端库版本接口可用。

该测试不连接数据库服务器，也不验证连接池、事务或 SQL 行为。它是客户端开发依赖检查，不应被误认为数据库集成测试已经完成。

## 4. 麒麟 V10 ARM64 部署检查

在目标麒麟 V10 ARM64 环境中，需先确认系统仓库实际提供的 Connector/C 开发包名称和版本，再将其纳入部署构建依赖。不要仅凭 MariaDB Server 10.3.39 推断客户端开发包版本。

建议检查：

```sh
dnf list available '*mariadb*'
pkg-config --modversion libmariadb
pkg-config --cflags --libs libmariadb
```

如果系统仓库没有 Connector/C 开发包，应单独评估兼容来源和 ABI，不得直接将 Debian 构建产物复制到麒麟系统使用。

## 5. 后续实施顺序

1. 在私有适配层封装 Connector/C，完成连接初始化和连接池；
2. 实现事务 begin、commit、rollback 和连接回收；
3. 实现预处理语句、参数绑定和结果读取；
4. 实现错误码映射、超时和连接损坏处理；
5. 使用真实 MariaDB Server 执行集成测试；
6. 在麒麟 V10 ARM64 + MariaDB 10.3.39 上完成兼容性验收。

远程 TCP 数据库连接在 TLS 配置未完成前不得启用；首期本机部署优先使用 Unix Socket。
