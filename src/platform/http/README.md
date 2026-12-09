# HTTP 服务与套接字模块

本模块负责 CIS HTTP/1.1 接入层，仅绑定 Unix 域套接字。实现位于 `server.c`，编译为 `cis_platform_http` 静态库（旧 `cis_http` 仅为迁移期 CMake ALIAS）。

## 主要职责
- 创建并监听配置指定的 Unix 域套接字。
- 解析 HTTP 请求行、请求头和请求体。
- 限制请求体大小、请求方法和连接等待时间。
- 通过通用回调将请求交给上层入站适配器；不包含 API 路径判断和业务路由。
- 使用固定工作线程和有界连接队列；队列满时返回 503。
- 限制请求头、请求体、读写超时；首版只支持 Content-Length 和 Connection: close。
- 在服务退出时安全关闭连接并仅清理本进程创建的套接字文件。

必须同时依赖文件系统权限和应用层身份认证、授权。不能把“请求来自本机套接字”当作管理员身份凭据。

HTTP 路由分发位于 `src/adapters/inbound/http/`；进程依赖装配位于 `src/bootstrap/`。不得把 Unix Socket 访问本身视为身份认证。
