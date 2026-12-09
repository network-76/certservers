# Debian 13 开发环境搭建

本文说明如何在一台刚通过 `debian-13.7.0-amd64-netinst.iso` 安装、软件包较精简的 Debian 13 x86_64 虚拟机上，准备 CIS 的 C 语言开发、编译和基础测试环境。

适用基线：远程 `main` 最新提交。功能开发应从最新 `main` 创建独立功能分支；不要再克隆已合并的历史功能分支。

> 本文以当前仓库的 `CMakeLists.txt` 和 Debian 13 GitHub Actions 构建流程为准。默认只安装当前常规构建必需的依赖。MariaDB 服务端、nginx 和铜锁不是编译当前默认目标的全部必需条件，分别在需要运行服务、部署 Web 入口或启用铜锁构建时安装。

## 1. 当前项目依赖清单

当前代码基线已包含签发基础能力（PR #9）及 Debian 13 CI 基础修复（PR #11）。PR #9 合并前和合并后 main push 的 Debian 13 x86_64 GitHub Actions 检查均已通过；这不替代本机真实 MariaDB、铜锁算法往返、银河麒麟 V10 ARM64、SDF 和协议互通验收。

### 1.1 必需的编译工具

| 组件 | Debian 软件包 | 用途 |
|---|---|---|
| GCC / GNU C 工具链 | `build-essential` | C 编译器、链接器、Make 和基础开发工具 |
| CMake | `cmake` | 生成和管理构建系统，项目要求 CMake 3.16 或更高版本 |
| Git | `git` | 获取项目源码、切换分支 |
| pkg-config | `pkg-config` | 查找 MariaDB Connector/C 的编译和链接参数 |
| CA 证书 | `ca-certificates` | HTTPS 下载和访问 Git 仓库时验证证书 |

### 1.2 必需的 C 开发库

| 组件 | Debian 软件包 | 用途 |
|---|---|---|
| MariaDB Connector/C 开发文件 | `libmariadb-dev` | 提供 MariaDB 客户端头文件、链接库和 `libmariadb.pc` |
| OpenLDAP 客户端开发文件 | `libldap2-dev` | 提供 `ldap.h`、`libldap` 和 `liblber`，用于目录认证适配 |

注意：

- MariaDB Server 与 MariaDB Connector/C 是两个不同组件。**编译 CIS 只需要 Connector/C 开发包，不要求本机安装 MariaDB Server**。
- OpenLDAP 开发包只提供客户端开发能力；CIS 对接企业 LDAP 服务时，LDAP 服务端可以部署在其他机器。
- 当前默认构建没有要求系统 OpenSSL 开发包。不要因为项目属于证书系统就自行把系统 OpenSSL 当作当前必需依赖。
- CMake 会检查上述开发依赖。缺少时，配置阶段会报出相应错误。

### 1.3 运行和部署组件（按需安装）

| 组件 | Debian 软件包 | 何时需要 |
|---|---|---|
| MariaDB Server | `mariadb-server` | 在本机运行数据库，进行真实数据库集成或本机联调时 |
| MariaDB 客户端 | `mariadb-client` | 使用命令行创建数据库、用户和检查数据库 |
| nginx | `nginx` | 需要通过 HTTPS 提供 Web 页面并反向代理 API 时 |
| systemd | Debian 13 系统自带 | 作为系统服务运行 CIS；精简安装通常也已包含 systemd |

### 1.4 铜锁（Tongsuo）——可选依赖

当前 CMake 将铜锁集成放在显式开关 `CERTSERVERS_WITH_TONGSUO` 后面，默认关闭。因此：

- 默认开发、编译和常规测试不需要下载或编译铜锁。
- 启用铜锁构建时，需要单独准备符合项目要求的铜锁 8.5.0 安装前缀，并通过 `TONGSUO_ROOT` 指定。
- 铜锁源码属于第三方项目；CIS 自己的适配代码位于 `src/adapters/outbound/tongsuo/`。不要把适配代码放入 `third_party/`。
- 按项目约定，当前阶段不在每次开发时反复下载、编译和验证铜锁；相关密码能力在后续集中测试。

官方源码仓库：[Tongsuo-Project/Tongsuo](https://github.com/Tongsuo-Project/Tongsuo)。

## 2. 更新 Debian 13 并安装基础编译环境

以具有 sudo 权限的普通用户执行。若当前登录的是 root，可以省略命令前的 `sudo`。

先更新软件包索引：

```bash
sudo apt update
sudo apt upgrade -y
```

安装当前项目必需的工具和开发库：

```bash
sudo apt install -y \
  ca-certificates \
  git \
  build-essential \
  cmake \
  pkg-config \
  libmariadb-dev \
  libldap2-dev
```

建议同时安装常用开发辅助工具：

```bash
sudo apt install -y \
  curl \
  wget \
  vim \
  less \
  file \
  procps \
  iproute2
```

以上辅助工具不属于 CMake 的硬性依赖，只是便于下载、编辑和排查问题。

## 3. 检查开发工具和依赖是否安装成功

执行：

```bash
gcc --version
make --version
cmake --version
git --version
pkg-config --version
pkg-config --modversion libmariadb
pkg-config --cflags --libs libmariadb
```

检查 LDAP 开发文件：

```bash
test -f /usr/include/ldap.h && echo "LDAP headers: OK"
ldconfig -p | grep -E 'libldap|liblber'
```

重点确认：

1. CMake 版本不低于 3.16。
2. `pkg-config --modversion libmariadb` 能输出版本号。
3. `pkg-config --cflags --libs libmariadb` 能输出头文件和链接参数。
4. `/usr/include/ldap.h` 存在，系统能找到 `libldap` 和 `liblber`。

## 4. 下载项目源码

建议将项目统一放在个人工作目录，例如 `~/work`：

```bash
mkdir -p ~/work
cd ~/work
git clone https://github.com/network-76/certservers.git
cd certservers
git fetch origin --prune
git switch main
git pull --ff-only origin main
```

检查当前分支：

```bash
git branch --show-current
git status
```

预期基线分支：

```text
main
```

开始一个新功能批次时，从已同步的 main 创建功能分支，例如：

```bash
git switch -c feature/certificate-delivery
```

同步 main 更新时：

```bash
git fetch origin --prune
git switch main
git pull --ff-only origin main
```

若正在功能分支开发，不要直接将其切换到 main；先提交或妥善保存工作区改动，再按团队分支策略同步 main。

## 5. 配置并编译

在仓库根目录执行。建议使用独立的 `build` 目录保存构建产物，不要把生成文件放进源码目录。

### 5.1 配置默认开发构建

```bash
cmake -S . -B build \
  -DCMAKE_BUILD_TYPE=Debug
```

如果配置成功，CMake 会在 `build/` 下生成本机构建文件。

### 5.2 编译

```bash
cmake --build build --parallel
```

如果希望限制并行任务数量，例如虚拟机只分配了 2 个 CPU：

```bash
cmake --build build --parallel 2
```

### 5.3 运行测试

```bash
ctest --test-dir build --output-on-failure
```

也可以查看测试列表：

```bash
ctest --test-dir build -N
```

当前默认测试主要覆盖代码编译、公共头文件、配置解析、运行时基础检查、HTTP 基础能力和 MariaDB Connector/C 客户端链接等。默认不要求启动 MariaDB Server，也不代表完整业务功能已经完成验收。

### 5.4 重新配置或清理构建目录

修改 CMake 选项后，重新执行配置和编译即可：

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build --parallel
```

如需完全重新生成构建目录：

```bash
rm -rf build
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build --parallel
```

## 6. MariaDB 本机联调环境（可选）

如果希望在 Debian 虚拟机内运行数据库，再安装服务端和命令行客户端：

```bash
sudo apt install -y mariadb-server mariadb-client
sudo systemctl enable --now mariadb
sudo systemctl status mariadb
```

进入数据库：

```bash
sudo mariadb
```

本机开发时建议优先使用 Unix Socket 连接数据库。项目数据库连接参数由 `/etc/cis/cis.conf` 管理；实际部署前应根据配置示例和数据库安全策略设置连接地址、数据库名和凭据。

### 6.1 启用需要真实数据库的集成测试

CMake 默认关闭需要真实 MariaDB Server 的测试。确认本机数据库已安装并运行后，才启用：

```bash
cmake -S . -B build \
  -DCMAKE_BUILD_TYPE=Debug \
  -DCERTSERVERS_WITH_MARIADB_TESTS=ON
cmake --build build --parallel
```

这些集成测试使用测试数据库连接参数，不能直接对生产数据库执行。测试所需的 Socket、数据库、用户和权限应按 `CMakeLists.txt` 中的测试环境配置准备。不要在生产数据库上复用测试账号或测试口令。

## 7. nginx（可选）

只有需要在本机验证 HTTPS 入口和反向代理时才安装：

```bash
sudo apt install -y nginx
sudo systemctl enable --now nginx
sudo systemctl status nginx
```

项目提供的 nginx 配置模板位于：

```text
deploy/nginx/certservers.conf
```

该模板使用示例域名 `certservers.example.invalid`，并引用以下示例证书路径：

- `/etc/ssl/certs/certservers-web.pem`
- `/etc/ssl/private/certservers-web.key`

部署前必须替换域名并准备真实可用的服务端证书和私钥，不能直接把示例配置当作生产配置启用。nginx 使用的 API Unix Socket 入口为：

```text
/var/run/cis.sock
```

systemd 服务在启动时创建该入口的符号链接，实际监听 Socket 位于服务专属运行目录：

```text
/run/cis/api.sock
```

CIS 进程只在由 systemd 创建且归服务用户所有的 `/run/cis` 目录中创建实际 Socket。服务单元将 `/run` 纳入 systemd 文件系统写入白名单，是为了让特权启动/停止辅助命令创建和清理 `/run/cis.sock` 符号链接；`/run` 本身仍由 root 所有且保持系统目录权限，CIS 服务用户不能因此直接在目录根部创建文件。nginx 运行用户需要对 `/run/cis` 目录具有遍历权限，并对 Socket 具有连接权限；部署时应按 nginx 用户组配置访问权限。开发环境中可先完成编译和本地程序测试，再单独进行 nginx 联调。

## 8. 安装编译产物（可选）

当前 CMake 安装规则将 `cis` 和 `cis-migrate` 安装到 `sbin`。例如安装到系统的 `/usr` 前缀：

```bash
sudo cmake --install build --prefix /usr
```

检查：

```bash
/usr/sbin/cis --help
/usr/sbin/cis-migrate --help
```

如果只是日常开发调试，可以直接运行构建目录中的程序，不必每次都安装到系统目录：

```bash
./build/cis --help
./build/cis --self-test
```

注意：安装可执行文件不等于完成生产部署。生产部署还需要准备配置文件、运行用户、数据目录、数据库、权限和服务配置。

## 9. systemd 服务文件（部署联调时使用）

项目服务模板：

```text
deploy/systemd/cis.service
```

该服务文件约定：

- 可执行文件：`/usr/sbin/cis`
- 配置文件：`/etc/cis/cis.conf`
- 服务用户和用户组：`certservers`
- 运行目录：`/run/cis`
- 实际监听 Socket：`/run/cis/api.sock`
- nginx 访问入口：`/var/run/cis.sock`（指向实际监听 Socket 的符号链接）
- 数据目录：`/var/lib/cis`

当前服务模板假定上述用户、目录和配置文件已经准备好。**不要在尚未完成这些准备时直接启用服务**。开发阶段优先从终端运行程序，便于观察错误信息；待运行配置和权限准备完整后，再进行 systemd 联调。

## 10. 常见问题

### 10.1 CMake 提示找不到 MariaDB

检查：

```bash
dpkg -l | grep libmariadb-dev
pkg-config --modversion libmariadb
pkg-config --cflags --libs libmariadb
```

如果没有安装：

```bash
sudo apt install -y libmariadb-dev pkg-config
```

### 10.2 CMake 提示找不到 ldap.h 或 OpenLDAP 库

安装：

```bash
sudo apt install -y libldap2-dev
```

然后重新配置：

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
```

### 10.3 修改依赖后仍然报旧的配置错误

清理 CMake 构建目录后重新配置：

```bash
rm -rf build
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build --parallel
```

### 10.4 虚拟机磁盘或内存不足

- 编译并行数可以通过 `--parallel 1` 或 `--parallel 2` 降低。
- 构建产物放在仓库的 `build/` 目录，必要时可删除后重新生成。
- 开发虚拟机建议预留足够磁盘空间；如果同时运行 MariaDB 和 nginx，还需要为服务进程预留内存。

## 11. 最小安装命令汇总

对于只准备当前 C 项目的编译和默认测试、不在本机运行数据库服务和 nginx 的情况，精简 Debian 13 安装后执行以下命令即可：

```bash
sudo apt update
sudo apt install -y ca-certificates git build-essential cmake pkg-config libmariadb-dev libldap2-dev

mkdir -p ~/work
cd ~/work
git clone https://github.com/network-76/certservers.git
cd certservers
git fetch origin --prune
git switch main
git pull --ff-only origin main

cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build --parallel 2
ctest --test-dir build --output-on-failure
```

## 12. 相关目录

| 路径 | 说明 |
|---|---|
| `CMakeLists.txt` | 项目构建目标、依赖查找、编译选项和测试定义 |
| `config/cis.conf.example` | CIS 配置文件示例 |
| `deploy/nginx/` | nginx 配置模板 |
| `deploy/systemd/` | systemd 服务模板 |
| `src/adapters/outbound/mariadb/` | MariaDB 持久化适配器 |
| `src/adapters/outbound/tongsuo/` | 铜锁出站适配代码 |
| `third_party/README.md` | 第三方源码目录管理约定 |
| `docs/04-技术设计/21-MariaDB客户端依赖与构建验证.md` | MariaDB Connector/C 依赖说明 |
| `.github/workflows/debian13-x86_64.yml` | Debian 13 构建验证流程 |
