# 集成测试说明

本目录用于存放多个模块协同工作的集成测试。

## 当前测试

- `mariadb_connector_smoke.c`：验证 MariaDB Connector/C 头文件、链接库及基础客户端初始化；不连接数据库服务端。
- `../unit/db_api_smoke.c`：验证数据库 API 的基础参数校验，以及 TLS 配置尚未实现时 TCP endpoint 被明确拒绝；不连接数据库服务端。
- `db_transaction_integration.c`：连接真实 MariaDB 服务端，验证只读事务、并发连接借还、提交/回滚和关闭等待超时；通过 `CERTSERVERS_WITH_MARIADB_TESTS=ON` 启用。
- `db_statement_integration.c`：验证预处理语句参数绑定和结果读取，覆盖有符号/无符号整数、BOOL、F64、文本、二进制、UTC 时间、NULL、空文本、16 KiB 列截断补取、参数复制、参数索引边界、活动语句事务保护，以及 reset 后未绑定参数拒绝；通过 `CERTSERVERS_WITH_MARIADB_TESTS=ON` 启用。
 
## 后续集成测试范围

- MariaDB 数据库连接、连接池、事务和数据一致性。
- 进一步补充超长 BYTES、边界日期、错误码分类和 Connector/C 版本兼容测试。
- CSR（证书签名请求）到 X.509 证书签发的完整流程。
- 证书吊销、CRL（证书吊销列表）生成和发布流程。
- Nginx 到 Unix 域套接字的反向代理。
- API 身份认证、权限控制和审计。
- 目标终端、RADIUS 服务端及 EAP-TLS 的端到端互通性。
- CRL 下载、签名验证、缓存、过期和故障处理。

涉及密码学和互通性的测试，应记录密码引擎版本、RADIUS 版本、TLS 库版本和终端环境。
