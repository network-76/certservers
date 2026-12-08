# 数据库访问模块

本目录实现 MariaDB 数据库基础设施适配器。

## 公共接口
- `include/certservers/db/db.h`：连接池管理和事务生命周期。
- `include/certservers/db/statement.h`：预处理语句、参数绑定和结果集读取。

接口设计以《数据库访问公共接口设计》为准。

## 私有实现职责
- 数据库连接池和连接生命周期管理。
- 事务 begin、commit、rollback 和连接回收。
- 预处理语句及参数绑定。
- 结果集类型转换和资源释放。
- MariaDB 错误码到 CIS 公共状态码的集中映射。
- 数据库结构迁移版本管理。

## 构建依赖
- 私有实现使用 MariaDB Connector/C；业务模块和公共头文件不得直接依赖其类型。
- CMake 通过 pkg-config 的 `libmariadb` 模块查找客户端开发库。
- Debian 13 CI 使用 `libmariadb-dev`；麒麟 V10 ARM64 应以目标系统仓库实际提供的 Connector/C 开发包为准。
- MariaDB Server 10.3.39 与 Connector/C 版本是两个独立版本号，不得混为一谈。
- `mariadb_connector_smoke` 只验证客户端开发依赖，不代表已连接数据库服务器或完成事务测试。

## 约束
- 业务 SQL 由各领域 Repository 持有，本模块不集中编写业务 SQL。
- 禁止将不可信输入直接拼接到 SQL 语句中；必须使用预处理语句和参数绑定。
- 不向业务模块暴露 MariaDB 原生连接、语句或结果集类型。
- 事务由应用用例创建和拥有；Repository 只借用事务句柄。
- 事务不跨线程，不跨越 LDAP、密码设备、文件或网络等外部副作用。
- 连接中断导致提交结果不确定时，必须返回专用状态并由上层核实业务事实，不得盲目重试。
