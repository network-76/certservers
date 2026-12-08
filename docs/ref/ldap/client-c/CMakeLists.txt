# EIDMP C 语言客户端 CMake 构建配置
cmake_minimum_required(VERSION 3.10)
project(eidmp_client_c C)

# 强制标准与安全编译选项
set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
add_compile_options(-Wall -Wextra -Werror -fPIC -O2)

# 头文件搜索路径
include_directories(
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)

# 查找系统 LDAP 与 SSL 库依赖
find_package(PkgConfig QUIET)
find_library(LDAP_LIB NAMES ldap libldap)
find_library(LBER_LIB NAMES lber liblber)
if(NOT LDAP_LIB OR NOT LBER_LIB)
    message(FATAL_ERROR "未找到 libldap/liblber，请安装 libldap2-dev 或 openldap-devel")
endif()
find_library(SSL_LIB NAMES ssl libssl)
find_library(CRYPTO_LIB NAMES crypto libcrypto)

# 核心源代码清单
set(EIDMP_CLIENT_SRCS
    src/eidmp_client.c
    src/eidmp_conn.c
    src/eidmp_bind.c
    src/eidmp_search.c
    src/eidmp_device_parse.c
    src/eidmp_device_search.c
    src/eidmp_heartbeat.c
    src/eidmp_mem.c
)

# 1. 构建静态库 libeidmp-ldap.a
add_library(eidmp_ldap_static STATIC ${EIDMP_CLIENT_SRCS})
set_target_properties(eidmp_ldap_static PROPERTIES OUTPUT_NAME "eidmp-ldap")
target_link_libraries(eidmp_ldap_static ${LDAP_LIB} ${LBER_LIB})
if(SSL_LIB AND CRYPTO_LIB)
    target_link_libraries(eidmp_ldap_static ${SSL_LIB} ${CRYPTO_LIB})
endif()

# 2. 构建动态共享库 libeidmp-ldap.so
add_library(eidmp_ldap_shared SHARED ${EIDMP_CLIENT_SRCS})
set_target_properties(eidmp_ldap_shared PROPERTIES OUTPUT_NAME "eidmp-ldap")
target_link_libraries(eidmp_ldap_shared ${LDAP_LIB} ${LBER_LIB})
if(SSL_LIB AND CRYPTO_LIB)
    target_link_libraries(eidmp_ldap_shared ${SSL_LIB} ${CRYPTO_LIB})
endif()

# 3. 构建独立诊断与测试 CLI 工具
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/cmd/main.c")
    add_executable(eidmp-ldap-client cmd/main.c)
    target_link_libraries(eidmp-ldap-client eidmp_ldap_static ${LDAP_LIB} ${LBER_LIB})
    if(SSL_LIB AND CRYPTO_LIB)
        target_link_libraries(eidmp-ldap-client ${SSL_LIB} ${CRYPTO_LIB})
    endif()
endif()

# 4. 构建嵌入式集成示例程序
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/examples/ac_auth_demo.c")
    add_executable(ac_auth_demo examples/ac_auth_demo.c)
    target_link_libraries(ac_auth_demo eidmp_ldap_static ${LDAP_LIB} ${LBER_LIB})
    if(SSL_LIB AND CRYPTO_LIB)
        target_link_libraries(ac_auth_demo ${SSL_LIB} ${CRYPTO_LIB})
    endif()
endif()

# 5. 构建纯 C 单元测试并注册 CTest
enable_testing()
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_device_utils.c")
    add_executable(test_device_utils tests/test_device_utils.c)
    target_link_libraries(test_device_utils eidmp_ldap_static ${LDAP_LIB} ${LBER_LIB})
    if(SSL_LIB AND CRYPTO_LIB)
        target_link_libraries(test_device_utils ${SSL_LIB} ${CRYPTO_LIB})
    endif()
    add_test(NAME test_device_utils COMMAND test_device_utils)
endif()

