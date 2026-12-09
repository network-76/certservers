cmake_minimum_required(VERSION 3.16)
project(certservers VERSION 0.1.0 LANGUAGES C)

# 工程代码规范：功能代码（src/include/tools）单文件不得超过 700 行；tests 测试代码不受此限制。
# 新增和修改代码必须提供必要的中文注释。模块应按职责拆分，避免超大文件。

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

# 配置阶段强制检查功能代码行数；测试代码不纳入 700 行限制。
file(GLOB_RECURSE CIS_C_CODE_FILES CONFIGURE_DEPENDS
    "${CMAKE_SOURCE_DIR}/src/*.c"
    "${CMAKE_SOURCE_DIR}/include/*.h"
    "${CMAKE_SOURCE_DIR}/tools/*.c"
)
foreach(CIS_CODE_FILE IN LISTS CIS_C_CODE_FILES)
    file(READ "${CIS_CODE_FILE}" CIS_CODE_CONTENT)
    string(REGEX MATCHALL "\n" CIS_CODE_NEWLINES "${CIS_CODE_CONTENT}")
    list(LENGTH CIS_CODE_NEWLINES CIS_CODE_LINE_COUNT)
    if(NOT CIS_CODE_CONTENT MATCHES "\n$")
        math(EXPR CIS_CODE_LINE_COUNT "${CIS_CODE_LINE_COUNT} + 1")
    endif()
    if(CIS_CODE_LINE_COUNT GREATER 700)
        message(FATAL_ERROR
            "功能代码文件超过 700 行限制：${CIS_CODE_FILE}（${CIS_CODE_LINE_COUNT} 行）")
    endif()
endforeach()

add_executable(cis src/main.c)
target_include_directories(cis PRIVATE include src/adapters/inbound/http)

if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(cis PRIVATE -Wall -Wextra -Wpedantic)
endif()

enable_testing()

# 密码服务公共接口与提供者无关的分发逻辑。
add_library(cis_crypto_engine STATIC src/modules/crypto/crypto_engine.c)
target_include_directories(cis_crypto_engine PUBLIC include)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(cis_crypto_engine PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(crypto_engine_smoke tests/unit/crypto_engine_smoke.c)
target_link_libraries(crypto_engine_smoke PRIVATE cis_crypto_engine)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(crypto_engine_smoke PRIVATE -Wall -Wextra -Wpedantic)
endif()
add_test(NAME crypto_engine_smoke COMMAND crypto_engine_smoke)

# 密钥管理应用层：软件私钥在线保护、生成编排及 MariaDB 元数据持久化。
add_library(cis_key_protection STATIC
    src/modules/key/key_protection.c
    src/modules/key/online_protector.c
)
target_include_directories(cis_key_protection PUBLIC include)
target_link_libraries(cis_key_protection PUBLIC cis_crypto_engine)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(cis_key_protection PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_library(cis_key_service STATIC
    src/modules/key/key_service.c
    src/modules/key/key_operation.c
)
target_include_directories(cis_key_service PUBLIC include)
target_link_libraries(cis_key_service PUBLIC cis_crypto_engine cis_key_protection)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(cis_key_service PRIVATE -Wall -Wextra -Wpedantic)
endif()


add_library(cis_systemd_credential_protector STATIC
    src/adapters/outbound/secrets/systemd_credential.c
)
target_include_directories(cis_systemd_credential_protector PUBLIC include)
target_link_libraries(cis_systemd_credential_protector PUBLIC cis_key_protection)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(cis_systemd_credential_protector PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(systemd_credential_smoke tests/unit/systemd_credential_smoke.c)
target_link_libraries(systemd_credential_smoke PRIVATE cis_systemd_credential_protector)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(systemd_credential_smoke PRIVATE -Wall -Wextra -Wpedantic)
endif()
add_test(NAME systemd_credential_smoke COMMAND systemd_credential_smoke)


add_executable(key_service_smoke tests/unit/key_service_smoke.c)
target_link_libraries(key_service_smoke PRIVATE cis_key_service)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(key_service_smoke PRIVATE -Wall -Wextra -Wpedantic)
endif()
add_test(NAME key_service_smoke COMMAND key_service_smoke)

add_executable(key_operation_smoke tests/unit/key_operation_smoke.c)
target_link_libraries(key_operation_smoke PRIVATE cis_key_service)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(key_operation_smoke PRIVATE -Wall -Wextra -Wpedantic)
endif()
add_test(NAME key_operation_smoke COMMAND key_operation_smoke)


add_library(cis_key_recovery STATIC src/modules/key/key_recovery.c)
target_include_directories(cis_key_recovery PUBLIC include)
target_link_libraries(cis_key_recovery PUBLIC cis_crypto_engine)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(cis_key_recovery PRIVATE -Wall -Wextra -Wpedantic)
endif()
add_executable(key_recovery_smoke tests/unit/key_recovery_smoke.c)
target_link_libraries(key_recovery_smoke PRIVATE cis_key_recovery)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(key_recovery_smoke PRIVATE -Wall -Wextra -Wpedantic)
endif()
add_test(NAME key_recovery_smoke COMMAND key_recovery_smoke)

add_library(cis_key_backup STATIC
    src/modules/key/key_backup.c
    src/modules/key/key_backup_failure.c
)
target_include_directories(cis_key_backup PUBLIC include)
target_link_libraries(cis_key_backup PUBLIC cis_crypto_engine)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(cis_key_backup PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_library(cis_key_backup_application STATIC
    src/modules/key/key_backup_service.c
)
target_include_directories(cis_key_backup_application PUBLIC include)
target_link_libraries(cis_key_backup_application PUBLIC cis_key_backup)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(cis_key_backup_application PRIVATE -Wall -Wextra -Wpedantic)
endif()
add_executable(key_backup_smoke tests/unit/key_backup_smoke.c)
target_link_libraries(key_backup_smoke PRIVATE cis_key_backup_application)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(key_backup_smoke PRIVATE -Wall -Wextra -Wpedantic)
endif()
add_test(NAME key_backup_smoke COMMAND key_backup_smoke)

add_library(cis_filesystem_key_backup_storage STATIC
    src/adapters/outbound/storage/filesystem_key_backup.c
)
target_include_directories(cis_filesystem_key_backup_storage PUBLIC include)
target_link_libraries(cis_filesystem_key_backup_storage PUBLIC cis_key_backup)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(cis_filesystem_key_backup_storage PRIVATE -Wall -Wextra -Wpedantic)
endif()
add_executable(filesystem_backup_storage_smoke tests/unit/filesystem_backup_storage_smoke.c)
target_link_libraries(filesystem_backup_storage_smoke PRIVATE cis_filesystem_key_backup_storage)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(filesystem_backup_storage_smoke PRIVATE -Wall -Wextra -Wpedantic)
endif()
add_test(NAME filesystem_backup_storage_smoke COMMAND filesystem_backup_storage_smoke)



add_library(cis_key_identifier STATIC src/modules/key/key_identifier.c)
target_include_directories(cis_key_identifier PUBLIC include)
target_link_libraries(cis_key_identifier PUBLIC cis_crypto_engine)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(cis_key_identifier PRIVATE -Wall -Wextra -Wpedantic)
endif()
add_executable(key_identifier_smoke tests/unit/key_identifier_smoke.c)
target_link_libraries(key_identifier_smoke PRIVATE cis_key_identifier)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(key_identifier_smoke PRIVATE -Wall -Wextra -Wpedantic)
endif()
add_test(NAME key_identifier_smoke COMMAND key_identifier_smoke)
target_link_libraries(cis_key_backup PUBLIC cis_key_identifier)
target_link_libraries(cis_key_service PUBLIC cis_key_identifier)





add_test(NAME runtime_smoke COMMAND cis --self-test)
set_tests_properties(runtime_smoke PROPERTIES
    PASS_REGULAR_EXPRESSION "cis runtime foundation ready"
)

# 每个公共头文件由独立翻译单元包含，避免头文件依赖其他头文件的偶然包含顺序。
add_executable(public_header_smoke
    tests/unit/public_header_smoke_main.c
    tests/unit/public_header_types.c
    tests/unit/public_header_status.c
    tests/unit/public_header_error.c
    tests/unit/public_header_string.c
    tests/unit/public_header_bytes.c
    tests/unit/public_header_time.c
    tests/unit/public_header_id.c
    tests/unit/public_header_db.c
    tests/unit/public_header_statement.c
    tests/unit/public_header_migration.c
    tests/unit/public_header_network_authorization.c
    tests/unit/public_header_directory.c
    tests/unit/public_header_audit.c
    tests/unit/public_header_application_network_authorization.c
    tests/unit/public_header_application_authorization.c
    tests/unit/public_header_authorization.c
    tests/unit/public_header_auth.c
    tests/unit/public_header_auth_session.c
    tests/unit/public_header_auth_credential.c
    tests/unit/public_header_config.c
    tests/unit/public_header_password_hash.c
    tests/unit/public_header_auth_password_hash.c
    tests/unit/public_header_local_authentication.c
    tests/unit/public_header_application_auth_session.c
    tests/unit/public_header_admin_bootstrap.c
    tests/unit/public_header_directory_authentication.c
    tests/unit/public_header_authentication.c
    tests/unit/public_header_audit_query.c
    tests/unit/public_header_http_server.c
    tests/unit/public_header_api_health.c
    tests/unit/public_header_runtime_authentication.c
    tests/unit/public_header_bootstrap_runtime.c
    tests/unit/public_header_api_authentication.c
    tests/unit/public_header_session_middleware.c
    tests/unit/public_header_admin_access_api.c
    tests/unit/public_header_application_admin_access_query.c
    tests/unit/public_header_api_audit.c
    tests/unit/public_header_api_authorization.c
    tests/unit/public_header_auth_management.c
    tests/unit/public_header_admin_access.c
    tests/unit/public_header_crypto_engine.c
    tests/unit/public_header_key_repository.c
    tests/unit/public_header_online_protector.c
    tests/unit/public_header_key_protection.c
    tests/unit/public_header_sdf_provider.c
    tests/unit/public_header_key_service.c
    tests/unit/public_header_key_recovery.c
    tests/unit/public_header_key_identifier.c
    tests/unit/public_header_systemd_credential.c
    tests/unit/public_header_key_backup.c
    tests/unit/public_header_key_backup_service.c
    tests/unit/public_header_certificate_repository.c
    tests/unit/public_header_issuer_repository.c
    tests/unit/public_header_issuance_service.c
    tests/unit/public_header_certificate_file_storage.c
    tests/unit/public_header_issuer_state.c
    tests/unit/public_header_filesystem_backup_storage.c
)
target_include_directories(public_header_smoke PRIVATE include)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(public_header_smoke PRIVATE -Wall -Wextra -Wpedantic)
endif()
add_test(NAME public_headers_compile COMMAND public_header_smoke)

# 配置解析独立于数据库和认证逻辑，便于启动早期执行严格配置校验。
add_library(cis_platform_config STATIC
    src/platform/config/config.c
)
target_include_directories(cis_platform_config PUBLIC include)
# 身份模块的密码策略解析属于身份业务配置，不属于通用平台配置。
add_library(cis_identity_config STATIC src/modules/identity/password_hash_config.c)
target_include_directories(cis_identity_config PUBLIC include)
target_link_libraries(cis_identity_config PUBLIC cis_platform_config)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(cis_identity_config PRIVATE -Wall -Wextra -Wpedantic)
endif()

# 密码记录格式属于身份模块；算法派生通过端口调用可替换的出站适配器。
add_library(cis_identity_password_records STATIC src/modules/identity/password_hash_record.c)
target_include_directories(cis_identity_password_records PUBLIC include)
target_link_libraries(cis_identity_password_records PUBLIC cis_identity_config)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(cis_identity_password_records PRIVATE -Wall -Wextra -Wpedantic)
endif()
target_link_libraries(cis PRIVATE cis_platform_config)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(cis_platform_config PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(config_parser_smoke
    tests/unit/config_parser_smoke.c
)
target_link_libraries(config_parser_smoke PRIVATE cis_platform_config)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(config_parser_smoke PRIVATE -Wall -Wextra -Wpedantic)
endif()
add_test(NAME config_parser_smoke COMMAND config_parser_smoke)

add_executable(password_hash_config_smoke
    tests/unit/password_hash_config_smoke.c
)
target_link_libraries(password_hash_config_smoke PRIVATE cis_identity_config)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(password_hash_config_smoke PRIVATE -Wall -Wextra -Wpedantic)
endif()
add_test(NAME password_hash_config_smoke COMMAND password_hash_config_smoke)

# MariaDB Server 与 Connector/C 是两个独立组件。
# 本目标只验证客户端开发依赖和基础 API，不要求 CI 启动数据库服务。
find_package(PkgConfig REQUIRED)
pkg_check_modules(MARIADB REQUIRED IMPORTED_TARGET libmariadb)
find_package(Threads REQUIRED)


# HTTP 接入层仅依赖 POSIX Unix 域套接字与 pthread，不引入额外 Web 框架依赖。
add_library(cis_platform_http STATIC
    src/platform/http/server.c
)
target_include_directories(cis_platform_http PUBLIC include)
target_link_libraries(cis_platform_http PUBLIC Threads::Threads)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(cis_platform_http PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_library(cis_api STATIC
    src/api/health.c
)
target_include_directories(cis_api PUBLIC include)
target_link_libraries(cis_api PUBLIC cis_platform_http)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(cis_api PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(http_server_integration
    tests/integration/http_server_integration.c
)
target_link_libraries(http_server_integration PRIVATE cis_api Threads::Threads)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(http_server_integration PRIVATE -Wall -Wextra -Wpedantic)
endif()
add_test(NAME http_server_integration COMMAND http_server_integration)
set_tests_properties(http_server_integration PROPERTIES TIMEOUT 15)

# 数据库访问实现是独立静态库；MariaDB 与 pthread 依赖不泄漏到公共头文件。
add_library(cis_platform_database STATIC
    src/platform/database/db.c
    src/platform/database/statement.c
    src/platform/database/migration.c
)
target_include_directories(cis_platform_database PUBLIC include)
target_link_libraries(cis_key_service PUBLIC cis_platform_database)
target_link_libraries(cis_key_backup_application PUBLIC cis_platform_database)

# MariaDB 持久化适配器按业务数据所有权拆分；Repository 接口由各模块 ports 定义。
function(cis_add_mariadb_adapter target)
    add_library(${target} STATIC ${ARGN})
    target_include_directories(${target} PUBLIC include)
    target_link_libraries(${target} PUBLIC cis_platform_database)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic)
    endif()
endfunction()
cis_add_mariadb_adapter(cis_mariadb_identity
    src/adapters/outbound/mariadb/identity/auth.c
    src/adapters/outbound/mariadb/identity/auth_query.c
    src/adapters/outbound/mariadb/identity/auth_credential.c
    src/adapters/outbound/mariadb/identity/auth_session.c
)
cis_add_mariadb_adapter(cis_mariadb_authorization
    src/adapters/outbound/mariadb/authorization/authorization.c
    src/adapters/outbound/mariadb/authorization/auth_management.c
    src/adapters/outbound/mariadb/authorization/admin_bootstrap.c
)
# 管理员初始化持久化会协调身份凭据与权限角色，因此授权适配器显式依赖身份适配器。
target_link_libraries(cis_mariadb_authorization PUBLIC cis_mariadb_identity)
cis_add_mariadb_adapter(cis_mariadb_directory src/adapters/outbound/mariadb/directory/directory.c)
cis_add_mariadb_adapter(cis_mariadb_network src/adapters/outbound/mariadb/network/network_authorization.c)
cis_add_mariadb_adapter(cis_mariadb_audit
    src/adapters/outbound/mariadb/audit/audit.c
    src/adapters/outbound/mariadb/audit/audit_query.c
)
# 签发实例、不可变签发配置和证书记录分别由签发模块 Repository 持久化。
cis_add_mariadb_adapter(cis_mariadb_issuance
    src/adapters/outbound/mariadb/issuance/issuer_repository.c
    src/adapters/outbound/mariadb/certificate/certificate_repository.c
)
# 应用层按实际使用的数据所有者显式链接 MariaDB 适配器，不设置聚合 Repository 目标。

# 应用用例层拥有事务，并协调多个 Repository；不将业务编排混入数据访问库。
# 身份句柄独立于数据库 Repository；仅认证模块内部拥有创建能力。
add_library(cis_auth STATIC
    src/modules/identity/principal.c
)

# 身份目录认证应用服务不依赖 LDAP SDK；OpenLDAP 仅存在于出站适配器中。
add_library(cis_directory_authentication STATIC
    src/modules/identity/application/directory_authentication.c
)
target_include_directories(cis_directory_authentication PUBLIC include PRIVATE src/modules/identity)
target_link_libraries(cis_directory_authentication PUBLIC cis_mariadb_identity cis_mariadb_directory cis_auth cis_platform_config)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(cis_directory_authentication PRIVATE -Wall -Wextra -Wpedantic)
endif()

find_path(OPENLDAP_INCLUDE_DIR ldap.h)
find_library(OPENLDAP_LDAP_LIBRARY NAMES ldap)
find_library(OPENLDAP_LBER_LIBRARY NAMES lber)
if(NOT OPENLDAP_INCLUDE_DIR OR NOT OPENLDAP_LDAP_LIBRARY OR NOT OPENLDAP_LBER_LIBRARY)
    message(FATAL_ERROR "OpenLDAP development files are required (Debian: libldap2-dev; Kylin: openldap-devel)")
endif()
add_library(cis_ldap_adapter STATIC src/adapters/outbound/ldap/directory_authenticator.c)
target_include_directories(cis_ldap_adapter PUBLIC include PRIVATE "${OPENLDAP_INCLUDE_DIR}")
target_link_libraries(cis_ldap_adapter PRIVATE "${OPENLDAP_LDAP_LIBRARY}" "${OPENLDAP_LBER_LIBRARY}")
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(cis_ldap_adapter PRIVATE -Wall -Wextra -Wpedantic)
endif()

target_include_directories(cis_auth PUBLIC include PRIVATE src/modules/identity)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(cis_auth PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(auth_principal_handle_smoke
    tests/unit/auth_principal_handle.c
)
target_include_directories(auth_principal_handle_smoke PRIVATE src/modules/identity)
target_link_libraries(auth_principal_handle_smoke PRIVATE cis_auth)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(auth_principal_handle_smoke PRIVATE -Wall -Wextra -Wpedantic)
endif()
add_test(NAME auth_principal_handle_smoke COMMAND auth_principal_handle_smoke)

add_library(cis_application STATIC
    src/application/network_authorization.c
    src/modules/authorization/application/authorization.c
    src/application/audit_query.c
    src/modules/authorization/application/admin_access.c
    src/modules/authorization/application/admin_access_query.c
)
target_include_directories(cis_application PUBLIC include PRIVATE src/modules/identity src/modules/authorization/application)
target_link_libraries(cis_application PUBLIC cis_mariadb_identity cis_mariadb_authorization cis_mariadb_directory cis_mariadb_network cis_mariadb_audit cis_auth)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(cis_application PRIVATE -Wall -Wextra -Wpedantic)
endif()
target_link_libraries(cis_platform_database PUBLIC PkgConfig::MARIADB Threads::Threads)

add_library(cis_key_repository_mariadb STATIC
    src/adapters/outbound/mariadb/key/key_repository.c
)
target_include_directories(cis_key_repository_mariadb PUBLIC include)
target_link_libraries(cis_key_repository_mariadb PUBLIC cis_platform_database)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(cis_key_repository_mariadb PRIVATE -Wall -Wextra -Wpedantic)
endif()


add_library(cis_key_backup_repository_mariadb STATIC
    src/adapters/outbound/mariadb/key/key_backup_repository.c
)
target_include_directories(cis_key_backup_repository_mariadb PUBLIC include)
target_link_libraries(cis_key_backup_repository_mariadb PUBLIC cis_platform_database)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(cis_key_backup_repository_mariadb PRIVATE -Wall -Wextra -Wpedantic)
endif()


if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(cis_platform_database PRIVATE -Wall -Wextra -Wpedantic)
endif()

# 运行时数据库配置与连接池生命周期适配；不将密码或 Connector/C 类型暴露给 HTTP 层。
add_library(cis_runtime_database STATIC src/runtime/database.c)
target_include_directories(cis_runtime_database PUBLIC include)
target_link_libraries(cis_runtime_database PUBLIC cis_platform_database cis_platform_config)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(cis_runtime_database PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(runtime_database_config_smoke tests/unit/runtime_database_config_smoke.c)
target_link_libraries(runtime_database_config_smoke PRIVATE cis_runtime_database)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(runtime_database_config_smoke PRIVATE -Wall -Wextra -Wpedantic)
endif()
add_test(NAME runtime_database_config_smoke COMMAND runtime_database_config_smoke)

add_executable(mariadb_connector_smoke
    tests/integration/mariadb_connector_smoke.c
)
target_link_libraries(mariadb_connector_smoke PRIVATE PkgConfig::MARIADB)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(mariadb_connector_smoke PRIVATE -Wall -Wextra -Wpedantic)
endif()
add_test(NAME mariadb_connector_smoke COMMAND mariadb_connector_smoke)

add_executable(cis-migrate
    tools/cis_migrate.c
)
target_link_libraries(cis-migrate PRIVATE cis_platform_database)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(cis-migrate PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_test(NAME cis_migrate_help COMMAND cis-migrate --help)
set_tests_properties(cis_migrate_help PROPERTIES
    PASS_REGULAR_EXPRESSION "CIS_DB_SOCKET"
)

add_executable(db_api_smoke
    tests/unit/db_api_smoke.c
)
target_link_libraries(db_api_smoke PRIVATE cis_platform_database)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(db_api_smoke PRIVATE -Wall -Wextra -Wpedantic)
endif()
add_test(NAME db_api_validation COMMAND db_api_smoke)

option(CERTSERVERS_WITH_MARIADB_TESTS "Enable tests requiring a live MariaDB server" OFF)
if(CERTSERVERS_WITH_MARIADB_TESTS)
    add_executable(db_transaction_integration
        tests/integration/db_transaction_integration.c
    )
    target_link_libraries(db_transaction_integration PRIVATE cis_platform_database Threads::Threads)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(db_transaction_integration PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME db_transaction_integration COMMAND db_transaction_integration)
    set_tests_properties(db_transaction_integration PROPERTIES
        ENVIRONMENT "CIS_TEST_DB_SOCKET=/tmp/cis-db.sock;CIS_TEST_DB_NAME=cis;CIS_TEST_DB_USER=cis_test;CIS_TEST_DB_PASSWORD=cis_test_password"
        TIMEOUT 30
    )

    add_executable(db_statement_integration
        tests/integration/db_statement_integration.c
    )
    target_link_libraries(db_statement_integration PRIVATE cis_platform_database)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(db_statement_integration PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME db_statement_integration COMMAND db_statement_integration)
    set_tests_properties(db_statement_integration PROPERTIES
        ENVIRONMENT "CIS_TEST_DB_SOCKET=/tmp/cis-db.sock;CIS_TEST_DB_NAME=cis;CIS_TEST_DB_USER=cis_test;CIS_TEST_DB_PASSWORD=cis_test_password"
        TIMEOUT 30
    )

    add_executable(db_dml_integration
        tests/integration/db_dml_integration.c
    )
    target_link_libraries(db_dml_integration PRIVATE cis_platform_database)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(db_dml_integration PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME db_dml_integration COMMAND db_dml_integration)
    set_tests_properties(db_dml_integration PROPERTIES
        ENVIRONMENT "CIS_TEST_DB_SOCKET=/tmp/cis-db.sock;CIS_TEST_DB_NAME=cis;CIS_TEST_DB_USER=cis_test;CIS_TEST_DB_PASSWORD=cis_test_password"
        TIMEOUT 30
    )

    add_executable(db_migration_integration
        tests/integration/db_migration_integration.c
    )
    target_link_libraries(db_migration_integration PRIVATE cis_platform_database)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(db_migration_integration PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME db_migration_integration COMMAND db_migration_integration)
    set_tests_properties(db_migration_integration PROPERTIES
        ENVIRONMENT "CIS_TEST_DB_SOCKET=/tmp/cis-db.sock;CIS_TEST_DB_NAME=cis;CIS_TEST_DB_USER=cis_test;CIS_TEST_DB_PASSWORD=cis_test_password;CIS_TEST_MIGRATIONS_DIR=${CMAKE_SOURCE_DIR}/tests/fixtures/migrations;CIS_TEST_PRODUCTION_MIGRATIONS_DIR=${CMAKE_SOURCE_DIR}/migrations"
        TIMEOUT 30
    )

    add_executable(issuance_repository_integration
        tests/integration/issuance_repository_integration.c
    )
    target_link_libraries(issuance_repository_integration PRIVATE
        cis_mariadb_issuance cis_key_repository_mariadb cis_platform_database
    )
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(issuance_repository_integration PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME issuance_repository_integration COMMAND issuance_repository_integration)
    set_tests_properties(issuance_repository_integration PROPERTIES
        ENVIRONMENT "CIS_TEST_DB_SOCKET=/tmp/cis-db.sock;CIS_TEST_DB_NAME=cis;CIS_TEST_DB_USER=cis_test;CIS_TEST_DB_PASSWORD=cis_test_password"
        TIMEOUT 30
        DEPENDS db_migration_integration
    )

    add_executable(audit_repository_integration
        tests/integration/audit_repository_integration.c
    )
    target_link_libraries(audit_repository_integration PRIVATE cis_mariadb_audit)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(audit_repository_integration PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME audit_repository_integration COMMAND audit_repository_integration)
    set_tests_properties(audit_repository_integration PROPERTIES
        ENVIRONMENT "CIS_TEST_DB_SOCKET=/tmp/cis-db.sock;CIS_TEST_DB_NAME=cis;CIS_TEST_DB_USER=cis_test;CIS_TEST_DB_PASSWORD=cis_test_password"
        TIMEOUT 30
        DEPENDS db_migration_integration
    )


    add_executable(auth_repository_concurrency_integration
        tests/integration/auth_repository_concurrency_integration.c
    )
    target_link_libraries(auth_repository_concurrency_integration PRIVATE cis_mariadb_identity Threads::Threads)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(auth_repository_concurrency_integration PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME auth_repository_concurrency_integration COMMAND auth_repository_concurrency_integration)
    set_tests_properties(auth_repository_concurrency_integration PROPERTIES
        ENVIRONMENT "CIS_TEST_DB_SOCKET=/tmp/cis-db.sock;CIS_TEST_DB_NAME=cis;CIS_TEST_DB_USER=cis_test;CIS_TEST_DB_PASSWORD=cis_test_password"
        TIMEOUT 30
        DEPENDS db_migration_integration
    )

    add_executable(auth_query_repository_integration
        tests/integration/auth_query_repository_integration.c
    )
    target_link_libraries(auth_query_repository_integration PRIVATE cis_mariadb_identity)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(auth_query_repository_integration PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME auth_query_repository_integration COMMAND auth_query_repository_integration)
    set_tests_properties(auth_query_repository_integration PROPERTIES
        ENVIRONMENT "CIS_TEST_DB_SOCKET=/tmp/cis-db.sock;CIS_TEST_DB_NAME=cis;CIS_TEST_DB_USER=cis_test;CIS_TEST_DB_PASSWORD=cis_test_password"
        TIMEOUT 30
        DEPENDS db_migration_integration
    )

    add_executable(key_repository_integration
        tests/integration/key_repository_integration.c
    )
    target_link_libraries(key_repository_integration PRIVATE cis_key_repository_mariadb cis_key_backup_repository_mariadb)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(key_repository_integration PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME key_repository_integration COMMAND key_repository_integration)
    set_tests_properties(key_repository_integration PROPERTIES
        ENVIRONMENT "CIS_TEST_DB_SOCKET=/tmp/cis-db.sock;CIS_TEST_DB_NAME=cis;CIS_TEST_DB_USER=cis_test;CIS_TEST_DB_PASSWORD=cis_test_password"
        TIMEOUT 30
        DEPENDS db_migration_integration
    )

    add_executable(auth_repository_integration
        tests/integration/auth_repository_integration.c
    )
    target_link_libraries(auth_repository_integration PRIVATE cis_mariadb_identity cis_mariadb_authorization)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(auth_repository_integration PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME auth_repository_integration COMMAND auth_repository_integration)
    set_tests_properties(auth_repository_integration PROPERTIES
        ENVIRONMENT "CIS_TEST_DB_SOCKET=/tmp/cis-db.sock;CIS_TEST_DB_NAME=cis;CIS_TEST_DB_USER=cis_test;CIS_TEST_DB_PASSWORD=cis_test_password"
        TIMEOUT 30
        DEPENDS db_migration_integration
    )

    add_executable(directory_principal_integration
        tests/integration/directory_principal_integration.c
    )
    target_link_libraries(directory_principal_integration PRIVATE cis_mariadb_identity cis_mariadb_directory)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(directory_principal_integration PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME directory_principal_integration COMMAND directory_principal_integration)
    set_tests_properties(directory_principal_integration PROPERTIES
        ENVIRONMENT "CIS_TEST_DB_SOCKET=/tmp/cis-db.sock;CIS_TEST_DB_NAME=cis;CIS_TEST_DB_USER=cis_test;CIS_TEST_DB_PASSWORD=cis_test_password"
        TIMEOUT 30
        DEPENDS db_migration_integration
    )

    add_executable(admin_bootstrap_integration
        tests/integration/admin_bootstrap_integration.c
    )
    target_link_libraries(admin_bootstrap_integration PRIVATE cis_mariadb_identity cis_mariadb_authorization cis_mariadb_audit)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(admin_bootstrap_integration PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME admin_bootstrap_integration COMMAND admin_bootstrap_integration)
    set_tests_properties(admin_bootstrap_integration PROPERTIES
        ENVIRONMENT "CIS_TEST_DB_SOCKET=/tmp/cis-db.sock;CIS_TEST_DB_NAME=cis;CIS_TEST_DB_USER=cis_test;CIS_TEST_DB_PASSWORD=cis_test_password"
        TIMEOUT 30
        DEPENDS db_migration_integration
    )

    add_executable(auth_credential_repository_integration
        tests/integration/auth_credential_repository_integration.c
    )
    target_link_libraries(auth_credential_repository_integration PRIVATE cis_mariadb_identity)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(auth_credential_repository_integration PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME auth_credential_repository_integration COMMAND auth_credential_repository_integration)
    set_tests_properties(auth_credential_repository_integration PROPERTIES
        ENVIRONMENT "CIS_TEST_DB_SOCKET=/tmp/cis-db.sock;CIS_TEST_DB_NAME=cis;CIS_TEST_DB_USER=cis_test;CIS_TEST_DB_PASSWORD=cis_test_password"
        TIMEOUT 30
        DEPENDS db_migration_integration
    )

    add_executable(auth_session_repository_integration
        tests/integration/auth_session_repository_integration.c
    )
    target_link_libraries(auth_session_repository_integration PRIVATE cis_mariadb_identity)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(auth_session_repository_integration PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME auth_session_repository_integration COMMAND auth_session_repository_integration)
    set_tests_properties(auth_session_repository_integration PROPERTIES
        ENVIRONMENT "CIS_TEST_DB_SOCKET=/tmp/cis-db.sock;CIS_TEST_DB_NAME=cis;CIS_TEST_DB_USER=cis_test;CIS_TEST_DB_PASSWORD=cis_test_password"
        TIMEOUT 30
        DEPENDS db_migration_integration
    )

    add_executable(authz_repository_integration
        tests/integration/authz_repository_integration.c
    )
    target_link_libraries(authz_repository_integration PRIVATE cis_mariadb_authorization)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(authz_repository_integration PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME authz_repository_integration COMMAND authz_repository_integration)
    set_tests_properties(authz_repository_integration PROPERTIES
        ENVIRONMENT "CIS_TEST_DB_SOCKET=/tmp/cis-db.sock;CIS_TEST_DB_NAME=cis;CIS_TEST_DB_USER=cis_test;CIS_TEST_DB_PASSWORD=cis_test_password"
        TIMEOUT 30
        DEPENDS db_migration_integration
    )

    add_executable(authz_application_integration
        tests/integration/authz_application_integration.c
    )
    target_include_directories(authz_application_integration PRIVATE src/modules/identity)
    target_link_libraries(authz_application_integration PRIVATE cis_application Threads::Threads)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(authz_application_integration PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME authz_application_integration COMMAND authz_application_integration)
    set_tests_properties(authz_application_integration PROPERTIES
        ENVIRONMENT "CIS_TEST_DB_SOCKET=/tmp/cis-db.sock;CIS_TEST_DB_NAME=cis;CIS_TEST_DB_USER=cis_test;CIS_TEST_DB_PASSWORD=cis_test_password"
        TIMEOUT 30
        DEPENDS db_migration_integration
    )

    add_executable(audit_query_application_integration
        tests/integration/audit_query_application_integration.c
    )
    target_include_directories(audit_query_application_integration PRIVATE src/modules/identity)
    target_link_libraries(audit_query_application_integration PRIVATE cis_application)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(audit_query_application_integration PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME audit_query_application_integration COMMAND audit_query_application_integration)
    set_tests_properties(audit_query_application_integration PROPERTIES
        ENVIRONMENT "CIS_TEST_DB_SOCKET=/tmp/cis-db.sock;CIS_TEST_DB_NAME=cis;CIS_TEST_DB_USER=cis_test;CIS_TEST_DB_PASSWORD=cis_test_password"
        TIMEOUT 30
        DEPENDS db_migration_integration
    )

    add_executable(network_authorization_audit_integration
        tests/integration/network_authorization_audit_integration.c
    )
    target_link_libraries(network_authorization_audit_integration PRIVATE cis_application)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(network_authorization_audit_integration PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME network_authorization_audit_integration COMMAND network_authorization_audit_integration)
    set_tests_properties(network_authorization_audit_integration PROPERTIES
        ENVIRONMENT "CIS_TEST_DB_SOCKET=/tmp/cis-db.sock;CIS_TEST_DB_NAME=cis;CIS_TEST_DB_USER=cis_test;CIS_TEST_DB_PASSWORD=cis_test_password"
        TIMEOUT 30
        DEPENDS db_migration_integration
    )

    add_executable(network_authorization_integration
        tests/integration/network_authorization_integration.c
    )
    target_link_libraries(network_authorization_integration PRIVATE cis_mariadb_network cis_mariadb_directory cis_mariadb_audit)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(network_authorization_integration PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME network_authorization_integration COMMAND network_authorization_integration)
    set_tests_properties(network_authorization_integration PROPERTIES
        ENVIRONMENT "CIS_TEST_DB_SOCKET=/tmp/cis-db.sock;CIS_TEST_DB_NAME=cis;CIS_TEST_DB_USER=cis_test;CIS_TEST_DB_PASSWORD=cis_test_password"
        TIMEOUT 30
        DEPENDS db_migration_integration
    )


endif()

install(TARGETS cis cis-migrate RUNTIME DESTINATION sbin)
install(FILES deploy/tmpfiles.d/cis.conf DESTINATION lib/tmpfiles.d)

    # 身份认证应用服务通过密码派生端口调用适配器，不受铜锁构建选项控制。
    add_library(cis_authentication STATIC
        src/modules/identity/application/local_authentication.c
        src/application/admin_bootstrap.c
        src/modules/identity/application/auth_session.c
        src/modules/identity/application/authentication.c
    )
    target_include_directories(cis_authentication PUBLIC include PRIVATE src/modules/identity)
    target_link_libraries(cis_authentication PUBLIC
        cis_mariadb_identity cis_mariadb_authorization cis_mariadb_audit cis_auth cis_identity_password_records cis_identity_config cis_directory_authentication
    )
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(cis_authentication PRIVATE -Wall -Wextra -Wpedantic)
    endif()

    # 运行时统一装配本地认证、目录登录、会话和审计查询服务。
    add_library(cis_runtime_authentication STATIC src/runtime/authentication.c)
    target_include_directories(cis_runtime_authentication PUBLIC include)
    target_link_libraries(cis_runtime_authentication PUBLIC cis_authentication cis_application cis_ldap_adapter)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(cis_runtime_authentication PRIVATE -Wall -Wextra -Wpedantic)
    endif()

    # 管理端认证 HTTP 路由只在明确启用铜锁的完整认证构建中链接。
    add_library(cis_api_authentication STATIC src/api/authentication.c)
    add_library(cis_api_audit STATIC src/api/audit.c)
    add_library(cis_api_authorization STATIC src/api/authorization.c)
    target_include_directories(cis_api_authorization PUBLIC include)
    target_link_libraries(cis_api_authorization PUBLIC cis_runtime_authentication)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(cis_api_authorization PRIVATE -Wall -Wextra -Wpedantic)
    endif()

    # HTTP 入站适配器只负责路由分发，底层传输由 cis_platform_http 提供。
    add_library(cis_http_inbound STATIC src/adapters/inbound/http/router.c)
    target_include_directories(cis_http_inbound PUBLIC include PRIVATE src/adapters/inbound/http)
    target_link_libraries(cis_http_inbound PUBLIC cis_api)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(cis_http_inbound PRIVATE -Wall -Wextra -Wpedantic)
    endif()

    # Bootstrap 是唯一组合根，负责配置、数据库、目录认证和运行时服务的创建销毁。
    add_library(cis_bootstrap STATIC src/bootstrap/runtime.c)
    target_include_directories(cis_bootstrap PUBLIC include)
    target_link_libraries(cis_bootstrap PUBLIC
        cis_runtime_database cis_identity_config cis_directory_authentication cis_ldap_adapter
        cis_key_protection
    )
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(cis_bootstrap PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    target_link_libraries(cis PRIVATE cis_bootstrap cis_http_inbound)
    add_executable(http_router_smoke tests/unit/http_router_smoke.c)
    target_include_directories(http_router_smoke PRIVATE include src/adapters/inbound/http)
    target_link_libraries(http_router_smoke PRIVATE cis_http_inbound)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(http_router_smoke PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME http_router_smoke COMMAND http_router_smoke)
    add_executable(bootstrap_smoke tests/unit/bootstrap_smoke.c)
    target_link_libraries(bootstrap_smoke PRIVATE cis_bootstrap)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(bootstrap_smoke PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME bootstrap_smoke COMMAND bootstrap_smoke)

    # 请求级授权事务入口的参数校验与资源清理回归测试。
    target_include_directories(cis_api_audit PUBLIC include)
    target_link_libraries(cis_api_audit PUBLIC cis_runtime_authentication)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(cis_api_audit PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    target_include_directories(cis_api_authentication PUBLIC include)
    target_link_libraries(cis_api_authentication PUBLIC cis_runtime_authentication)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(cis_api_authentication PRIVATE -Wall -Wextra -Wpedantic)
    endif()




    # 签发应用层只依赖密码服务端口、密钥应用服务和 Repository，不直接依赖铜锁 SDK。
    add_library(cis_issuance_application STATIC src/modules/issuance/issuance_service.c)
    target_include_directories(cis_issuance_application PUBLIC include)
    target_link_libraries(cis_issuance_application PUBLIC
        cis_crypto_engine cis_key_service cis_platform_database cis_mariadb_issuance
    )
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(cis_issuance_application PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_executable(issuance_service_smoke tests/unit/issuance_service_smoke.c)
    target_link_libraries(issuance_service_smoke PRIVATE cis_issuance_application)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(issuance_service_smoke PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME issuance_service_smoke COMMAND issuance_service_smoke)

    add_executable(issuance_service_flow_smoke tests/unit/issuance_service_flow_smoke.c)
    target_link_libraries(issuance_service_flow_smoke PRIVATE cis_issuance_application)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(issuance_service_flow_smoke PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME issuance_service_flow_smoke COMMAND issuance_service_flow_smoke)

    add_library(cis_issuer_domain STATIC src/modules/issuance/issuer_state.c)
    target_include_directories(cis_issuer_domain PUBLIC include)
    target_link_libraries(cis_mariadb_issuance PUBLIC cis_issuer_domain)
    add_executable(issuer_state_smoke tests/unit/issuer_state_smoke.c)
    target_link_libraries(issuer_state_smoke PRIVATE cis_issuer_domain)
    add_test(NAME issuer_state_smoke COMMAND issuer_state_smoke)

    add_library(cis_certificate_file_storage STATIC src/adapters/outbound/storage/certificate_file_storage.c)
    target_include_directories(cis_certificate_file_storage PUBLIC include)
    add_executable(certificate_file_storage_smoke tests/unit/certificate_file_storage_smoke.c)
    target_link_libraries(certificate_file_storage_smoke PRIVATE cis_certificate_file_storage)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(certificate_file_storage_smoke PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME certificate_file_storage_smoke COMMAND certificate_file_storage_smoke)

option(CERTSERVERS_WITH_TONGSUO "Build Tongsuo 8.5.0 integration smoke test" OFF)
set(TONGSUO_ROOT "" CACHE PATH "Absolute Tongsuo installation prefix")

if(CERTSERVERS_WITH_TONGSUO)
    if(NOT TONGSUO_ROOT)
        message(FATAL_ERROR "CERTSERVERS_WITH_TONGSUO requires -DTONGSUO_ROOT=/absolute/prefix")
    endif()

    find_path(TONGSUO_INCLUDE_DIR openssl/tsapi.h
        PATHS "${TONGSUO_ROOT}/include"
        NO_DEFAULT_PATH
        REQUIRED
    )
    find_library(TONGSUO_SSL_LIBRARY ssl
        PATHS "${TONGSUO_ROOT}/lib" "${TONGSUO_ROOT}/lib64"
        NO_DEFAULT_PATH
        REQUIRED
    )
    find_library(TONGSUO_CRYPTO_LIBRARY crypto
        PATHS "${TONGSUO_ROOT}/lib" "${TONGSUO_ROOT}/lib64"
        NO_DEFAULT_PATH
        REQUIRED
    )

    add_executable(tongsuo_smoke tests/tongsuo_smoke.c)
    target_include_directories(tongsuo_smoke PRIVATE "${TONGSUO_INCLUDE_DIR}")
    target_link_libraries(tongsuo_smoke PRIVATE
        "${TONGSUO_SSL_LIBRARY}"
        "${TONGSUO_CRYPTO_LIBRARY}"
    )
    set_target_properties(tongsuo_smoke PROPERTIES
        BUILD_RPATH "${TONGSUO_ROOT}/lib;${TONGSUO_ROOT}/lib64"
    )
    add_test(NAME tongsuo_8_5_tsapi_smoke COMMAND tongsuo_smoke)

    # 铜锁密码派生适配器只实现身份模块定义的密码哈希端口。
    add_library(cis_password_hash_tongsuo STATIC
        src/adapters/outbound/tongsuo/password_hash.c
        src/adapters/outbound/tongsuo/crypto_provider.c
    )
    target_include_directories(cis_password_hash_tongsuo
        PUBLIC include
        PRIVATE "${TONGSUO_INCLUDE_DIR}"
    )
    target_link_libraries(cis_password_hash_tongsuo PUBLIC "${TONGSUO_CRYPTO_LIBRARY}")
    set_target_properties(cis_password_hash_tongsuo PROPERTIES
        BUILD_RPATH "${TONGSUO_ROOT}/lib;${TONGSUO_ROOT}/lib64"
    )
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(cis_password_hash_tongsuo PRIVATE -Wall -Wextra -Wpedantic)
    endif()


    # 证书业务密码提供者：铜锁 SM2 密钥生成及 SM2/SM3 签名验签。
    add_library(cis_crypto_tongsuo STATIC
        src/adapters/outbound/tongsuo/crypto_engine.c
        src/adapters/outbound/tongsuo/x509.c
    )
    target_include_directories(cis_crypto_tongsuo PUBLIC include PRIVATE "${TONGSUO_INCLUDE_DIR}")
    target_link_libraries(cis_crypto_tongsuo PUBLIC cis_crypto_engine "${TONGSUO_CRYPTO_LIBRARY}")
    set_target_properties(cis_crypto_tongsuo PROPERTIES
        BUILD_RPATH "${TONGSUO_ROOT}/lib;${TONGSUO_ROOT}/lib64"
    )
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(cis_crypto_tongsuo PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_executable(tongsuo_crypto_engine_smoke tests/tongsuo_crypto_engine_smoke.c)
    target_link_libraries(tongsuo_crypto_engine_smoke PRIVATE cis_crypto_tongsuo)
    set_target_properties(tongsuo_crypto_engine_smoke PROPERTIES
        BUILD_RPATH "${TONGSUO_ROOT}/lib;${TONGSUO_ROOT}/lib64"
    )
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(tongsuo_crypto_engine_smoke PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME tongsuo_crypto_engine_smoke COMMAND tongsuo_crypto_engine_smoke)

    # 启用铜锁时，将密码服务、密钥管理、签发和认证服务接入进程级组合根。
    target_link_libraries(cis_bootstrap PUBLIC
        cis_runtime_authentication
        cis_crypto_tongsuo
        cis_issuance_application
        cis_mariadb_issuance
        cis_certificate_file_storage
        cis_key_service
        cis_key_repository_mariadb
        cis_key_backup
        cis_key_backup_repository_mariadb
        cis_filesystem_key_backup_storage
        cis_systemd_credential_protector
    )

    # 请求级会话中间件统一验证 Cookie、创建主体句柄并执行 CSRF 防护。
    add_library(cis_api_session STATIC src/api/session_middleware.c)
    target_include_directories(cis_api_session PUBLIC include PRIVATE "${TONGSUO_INCLUDE_DIR}")
    target_link_libraries(cis_api_session PUBLIC cis_runtime_authentication "${TONGSUO_CRYPTO_LIBRARY}")
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(cis_api_session PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_library(cis_api_admin_access STATIC
        src/api/admin_access.c
        src/api/admin_access_query.c
    )
    target_include_directories(cis_api_admin_access PUBLIC include PRIVATE src/api "${TONGSUO_INCLUDE_DIR}")
    target_link_libraries(cis_api_admin_access PUBLIC
        cis_runtime_authentication "${TONGSUO_CRYPTO_LIBRARY}"
    )
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(cis_api_admin_access PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_library(cis_api_key_management STATIC src/api/key_management.c)
    target_include_directories(cis_api_key_management PUBLIC include)
    target_link_libraries(cis_api_key_management PUBLIC
        cis_api_authorization cis_key_repository_mariadb
        cis_key_backup_repository_mariadb
    )
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(cis_api_key_management PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    target_link_libraries(cis_http_inbound PUBLIC
        cis_api_authentication cis_api_audit cis_api_session
        cis_api_admin_access cis_api_key_management
    )
    add_executable(key_management_api_smoke tests/unit/key_management_api_smoke.c)
    target_link_libraries(key_management_api_smoke PRIVATE cis_api_key_management)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(key_management_api_smoke PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME key_management_api_smoke COMMAND key_management_api_smoke)

    target_compile_definitions(cis_bootstrap PRIVATE CIS_WITH_TONGSUO=1)
    target_compile_definitions(cis_http_inbound PRIVATE CIS_WITH_TONGSUO=1)
    target_link_libraries(http_router_smoke PRIVATE cis_password_hash_tongsuo)
    target_link_libraries(bootstrap_smoke PRIVATE cis_password_hash_tongsuo)
    target_link_libraries(cis PRIVATE cis_password_hash_tongsuo)
    add_executable(api_authorization_smoke tests/unit/api_authorization_smoke.c)
    target_link_libraries(api_authorization_smoke PRIVATE cis_api_authorization cis_password_hash_tongsuo)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(api_authorization_smoke PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME api_authorization_smoke COMMAND api_authorization_smoke)

endif()


if(CERTSERVERS_WITH_TONGSUO)
    # 首次管理员初始化命令仅在铜锁可用时构建，避免链接系统 OpenSSL。
    add_executable(cis-admin-init src/tools/admin_init.c)
    target_include_directories(cis-admin-init PRIVATE include "${TONGSUO_INCLUDE_DIR}")
    target_link_libraries(cis-admin-init PRIVATE cis_platform_config cis_identity_config cis_authentication cis_password_hash_tongsuo)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(cis-admin-init PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    install(TARGETS cis-admin-init RUNTIME DESTINATION sbin)
endif()
