#define _POSIX_C_SOURCE 200809L
#include "certservers/api/health.h"
#include "certservers/config/config.h"
#include "certservers/config/password_hash.h"
#include "certservers/http/server.h"
#include "certservers/runtime/database.h"
#include "certservers/db/db.h"
#include "certservers/application/directory_authentication.h"
#ifdef CIS_WITH_TONGSUO
#include "certservers/runtime/authentication.h"
#endif

#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CIS_DEFAULT_CONFIG_PATH "/etc/cis/cis.conf"

typedef struct {
    cis_http_server_t *server;
    sigset_t signals;
} cis_signal_context_t;

/* 输出命令行帮助，说明配置文件参数。 */
static void cis_print_help(const char *program)
{
    printf("Usage: %s [--config PATH]\n", program);
    puts("       --help       Show this help");
    puts("       --version    Show version");
}

/* 输出当前工程版本；该版本号与 CMake project version 保持一致。 */
static void cis_print_version(void)
{
    puts("cis 0.1.0");
}

/* 解析无符号整数配置，拒绝符号、空值、溢出和越界。 */
static int cis_parse_unsigned(const char *text, int base,
                              unsigned long maximum, unsigned long *out)
{
    char *end = NULL;
    unsigned long value;
    if (text == NULL || *text == '\0' || *text == '-') return 0;
    errno = 0;
    value = strtoul(text, &end, base);
    if (errno != 0 || end == text || *end != '\0' || value > maximum) return 0;
    *out = value;
    return 1;
}

/* 从配置读取可选正整数；缺省时使用代码定义的安全默认值。 */
static int cis_config_unsigned(const cis_config_t *config, const char *key,
                               unsigned long default_value,
                               unsigned long maximum, unsigned long *out)
{
    const char *value = cis_config_get(config, "server", key);
    if (value == NULL) {
        *out = default_value;
        return 1;
    }
    return cis_parse_unsigned(value, 10, maximum, out);
}

/* 等待 SIGINT/SIGTERM 后请求 HTTP 服务有序停止。 */
static void *cis_signal_waiter(void *argument)
{
    cis_signal_context_t *context = (cis_signal_context_t *)argument;
    int received = 0;
    if (sigwait(&context->signals, &received) == 0)
        cis_http_server_stop(context->server);
    return NULL;
}

/* 解析配置并启动 Unix 域 HTTP 服务；依赖尚未接入时 readiness 保持失败关闭。 */
int main(int argc, char **argv)
{
    const char *config_path = CIS_DEFAULT_CONFIG_PATH;
    const char *socket_path;
    cis_config_t *config = NULL;
    cis_db_t *database = NULL;
    cis_directory_auth_service_t *directory_auth = NULL;
#ifdef CIS_WITH_TONGSUO
    cis_runtime_authentication_t *runtime_auth = NULL;
#endif
    cis_error_t database_error = {0};
    cis_error_t directory_error = {0};
    cis_http_server_t *server = NULL;
    cis_http_server_config_t server_config;
    cis_api_health_state_t health_state = {0};
    cis_password_hash_config_t password_policy = {0};
    cis_signal_context_t signal_context;
    pthread_t signal_thread;
    sigset_t signal_set;
    char error_key[64] = {0};
    size_t error_line = 0U;
    unsigned long socket_mode, workers, queue_capacity, max_body;
    int index, signal_thread_started = 0;
    cis_status_t status;

    for (index = 1; index < argc; ++index) {
        if (strcmp(argv[index], "--help") == 0 && argc == 2) {
            cis_print_help(argv[0]);
            return 0;
        }
        if (strcmp(argv[index], "--version") == 0 && argc == 2) {
            cis_print_version();
            return 0;
        }
        if (strcmp(argv[index], "--config") == 0 && index + 1 < argc) {
            config_path = argv[++index];
            continue;
        }
        if (strcmp(argv[index], "--self-test") == 0 && argc == 2) {
            puts("cis runtime foundation ready");
            return 0;
        }
        fprintf(stderr, "invalid command-line argument: %s\n", argv[index]);
        cis_print_help(argv[0]);
        return 2;
    }

    status = cis_config_create(&config);
    if (status == CIS_OK)
        status = cis_config_load_file(config, config_path, &error_line);
    if (status != CIS_OK) {
        if (error_line != 0U)
            fprintf(stderr, "invalid configuration syntax at line %zu\n", error_line);
        else
            fprintf(stderr, "unable to load configuration file: %s\n", config_path);
        cis_config_destroy(config);
        return 1;
    }
    status = cis_password_hash_config_load(
        config, &password_policy, error_key, sizeof(error_key));
    if (status != CIS_OK) {
        fprintf(stderr, "invalid password hash configuration: %s\n", error_key);
        cis_config_destroy(config);
        return 1;
    }
    status = cis_runtime_database_open_from_config(config, &database, &database_error);
    if (status != CIS_OK) {
        fprintf(stderr, "unable to initialize database (status=%d, key=%s)\n",
                (int)status, database_error.message_key);
        cis_config_destroy(config);
        return 1;
    }
    /* 数据库已连接；认证/目录/会话服务接入前，整体业务就绪状态仍保持失败关闭。 */
    health_state.dependencies_ready = 0;

    /* 配置了企业目录时，在启动阶段校验配置并装载服务绑定凭据。 */
    if (cis_config_get(config, "ldap", "url") != NULL) {
        status = cis_directory_auth_service_create_from_config(
            database, config, &directory_auth, &directory_error);
        if (status != CIS_OK) {
            fprintf(stderr, "unable to initialize directory service (status=%d, key=%s)\n",
                    (int)status, directory_error.message_key);
            (void)cis_runtime_database_close(database, 5000U, NULL);
            cis_config_destroy(config);
            return 1;
        }
    }

#ifdef CIS_WITH_TONGSUO
    status = cis_runtime_authentication_create(
        database, config, &password_policy, directory_auth,
        &runtime_auth, &directory_error);
    if (status != CIS_OK) {
        fprintf(stderr, "unable to initialize authentication services (status=%d, key=%s)\\n",
                (int)status, directory_error.message_key);
        cis_runtime_authentication_destroy(runtime_auth);
#ifdef CIS_WITH_TONGSUO
        cis_runtime_authentication_destroy(runtime_auth);
#endif
        cis_directory_auth_service_destroy(directory_auth);
        (void)cis_runtime_database_close(database, 5000U, NULL);
        cis_config_destroy(config);
        return 1;
    }
#endif
    #ifdef CIS_WITH_TONGSUO
    cis_runtime_authentication_destroy(runtime_auth);
#endif
#ifdef CIS_WITH_TONGSUO
        cis_runtime_authentication_destroy(runtime_auth);
#endif
        cis_directory_auth_service_destroy(directory_auth);
        (void)cis_runtime_database_close(database, 5000U, NULL);
        cis_config_destroy(config);
        return 1;
    }
#endif

    socket_path = cis_config_get(config, "server", "socket_path");
    if (socket_path == NULL || socket_path[0] != '/' ||
        !cis_config_unsigned(config, "socket_mode", 0660U, 0770U, &socket_mode) ||
        !cis_config_unsigned(config, "worker_count", 4U, 32U, &workers) ||
        !cis_config_unsigned(config, "queue_capacity", 32U, 128U, &queue_capacity) ||
        !cis_config_unsigned(config, "max_body_size", 65536U, 1048576U, &max_body) ||
        workers == 0U || queue_capacity < workers || max_body == 0U ||
        (socket_mode & 0007U) != 0U || (socket_mode & 0111U) != 0U) {
        fputs("invalid [server] configuration\n", stderr);
#ifdef CIS_WITH_TONGSUO
        cis_runtime_authentication_destroy(runtime_auth);
#endif
        cis_directory_auth_service_destroy(directory_auth);
        (void)cis_runtime_database_close(database, 5000U, NULL);
        cis_config_destroy(config);
        return 1;
    }
    memset(&server_config, 0, sizeof(server_config));
    server_config.socket_path = socket_path;
    server_config.socket_mode = (unsigned int)socket_mode;
    server_config.worker_count = (size_t)workers;
    server_config.queue_capacity = (size_t)queue_capacity;
    server_config.max_body_size = (size_t)max_body;
    status = cis_http_server_create(&server_config, cis_api_health_handle,
                                    &health_state, &server);
    if (status != CIS_OK) {
        fprintf(stderr, "unable to create HTTP server (status=%d)\n", (int)status);
#ifdef CIS_WITH_TONGSUO
        cis_runtime_authentication_destroy(runtime_auth);
#endif
        cis_directory_auth_service_destroy(directory_auth);
        (void)cis_runtime_database_close(database, 5000U, NULL);
        cis_config_destroy(config);
        return 1;
    }

    sigemptyset(&signal_set);
    sigaddset(&signal_set, SIGINT);
    sigaddset(&signal_set, SIGTERM);
    if (pthread_sigmask(SIG_BLOCK, &signal_set, NULL) != 0) {
        fputs("unable to configure termination signals\n", stderr);
        cis_http_server_destroy(server);
#ifdef CIS_WITH_TONGSUO
    cis_runtime_authentication_destroy(runtime_auth);
#endif
    cis_directory_auth_service_destroy(directory_auth);
        (void)cis_runtime_database_close(database, 5000U, NULL);
        cis_config_destroy(config);
        return 1;
    }
    signal_context.server = server;
    signal_context.signals = signal_set;
    if (pthread_create(&signal_thread, NULL, cis_signal_waiter, &signal_context) == 0)
        signal_thread_started = 1;
    else {
        fputs("unable to create termination signal waiter\n", stderr);
        cis_http_server_destroy(server);
#ifdef CIS_WITH_TONGSUO
        cis_runtime_authentication_destroy(runtime_auth);
#endif
        cis_directory_auth_service_destroy(directory_auth);
        (void)cis_runtime_database_close(database, 5000U, NULL);
        cis_config_destroy(config);
        return 1;
    }

    fprintf(stdout, "CIS HTTP service listening on %s\n", socket_path);
    fflush(stdout);
    status = cis_http_server_run(server);
    if (signal_thread_started) {
        (void)pthread_cancel(signal_thread);
        (void)pthread_join(signal_thread, NULL);
    }
    cis_http_server_destroy(server);
#ifdef CIS_WITH_TONGSUO
        cis_runtime_authentication_destroy(runtime_auth);
#endif
        cis_directory_auth_service_destroy(directory_auth);
    if (cis_runtime_database_close(database, 30000U, &database_error) != CIS_OK) {
        fprintf(stderr, "database shutdown failed (key=%s)\n",
                database_error.message_key);
        status = CIS_ERR_INTERNAL;
    }
    cis_config_destroy(config);
    if (status != CIS_OK) {
        fprintf(stderr, "CIS HTTP service stopped with status=%d\n", (int)status);
        return 1;
    }
    return 0;
}
