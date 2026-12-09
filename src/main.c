#define _POSIX_C_SOURCE 200809L
/* 中文模块说明：进程入口只负责命令行、信号和 HTTP 服务生命周期。 */
#include "certservers/bootstrap/runtime.h"
#include "router.h"
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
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

/* 等待 SIGINT/SIGTERM 后请求 HTTP 服务有序停止。 */
static void *cis_signal_waiter(void *argument)
{
    cis_signal_context_t *context = (cis_signal_context_t *)argument;
    int received = 0;
    if (sigwait(&context->signals, &received) == 0)
        cis_http_server_stop(context->server);
    return NULL;
}

/* 解析命令行并委托 bootstrap、路由适配器和 HTTP 平台启动服务。 */
int main(int argc, char **argv)
{
    const char *config_path = CIS_DEFAULT_CONFIG_PATH;
    cis_bootstrap_runtime_t *runtime = NULL;
    cis_http_router_t *router = NULL;
    cis_http_server_t *server = NULL;
    const cis_http_server_config_t *server_config;
    const cis_api_health_state_t *health;
    cis_error_t error = {0};
    cis_status_t status = CIS_ERR_INTERNAL;
    cis_signal_context_t signal_context;
    pthread_t signal_thread;
    sigset_t signal_set;
    int index, signal_thread_started = 0, exit_code = 1;

    for (index = 1; index < argc; ++index) {
        if (strcmp(argv[index], "--help") == 0 && argc == 2) {
            cis_print_help(argv[0]);
            return 0;
        }
        if (strcmp(argv[index], "--version") == 0 && argc == 2) {
            cis_print_version();
            return 0;
        }
        if (strcmp(argv[index], "--self-test") == 0 && argc == 2) {
            puts("cis runtime foundation ready");
            return 0;
        }
        if (strcmp(argv[index], "--config") == 0 && index + 1 < argc) {
            config_path = argv[++index];
            continue;
        }
        fprintf(stderr, "invalid command-line argument: %s\n", argv[index]);
        cis_print_help(argv[0]);
        return 2;
    }

    status = cis_bootstrap_runtime_create(config_path, &runtime, &error);
    if (status != CIS_OK) {
        fprintf(stderr, "CIS dependency initialization failed (status=%d, key=%s)\n",
                (int)status, error.message_key);
        goto cleanup;
    }
    server_config = cis_bootstrap_http_config(runtime);
    health = cis_bootstrap_health_state(runtime);
    status = cis_http_router_create(cis_bootstrap_authentication(runtime),
                                    cis_bootstrap_key_service(runtime),
                                    health, &router);
    if (status != CIS_OK) {
        fprintf(stderr, "unable to create HTTP router (status=%d)\n", (int)status);
        goto cleanup;
    }
    status = cis_http_server_create(server_config, cis_http_router_handle,
                                    router, &server);
    if (status != CIS_OK) {
        fprintf(stderr, "unable to create HTTP server (status=%d)\n", (int)status);
        goto cleanup;
    }

    sigemptyset(&signal_set);
    sigaddset(&signal_set, SIGINT);
    sigaddset(&signal_set, SIGTERM);
    if (pthread_sigmask(SIG_BLOCK, &signal_set, NULL) != 0) {
        fputs("unable to configure termination signals\n", stderr);
        status = CIS_ERR_INTERNAL;
        goto cleanup;
    }
    signal_context.server = server;
    signal_context.signals = signal_set;
    if (pthread_create(&signal_thread, NULL, cis_signal_waiter, &signal_context) != 0) {
        fputs("unable to create termination signal waiter\n", stderr);
        status = CIS_ERR_INTERNAL;
        goto cleanup;
    }
    signal_thread_started = 1;
    fprintf(stdout, "CIS HTTP service listening on %s\n", server_config->socket_path);
    fflush(stdout);
    status = cis_http_server_run(server);
    exit_code = status == CIS_OK ? 0 : 1;

cleanup:
    if (signal_thread_started) {
        if (status != CIS_OK) (void)pthread_cancel(signal_thread);
        (void)pthread_join(signal_thread, NULL);
    }
    cis_http_server_destroy(server);
    cis_http_router_destroy(router);
    if (runtime != NULL && cis_bootstrap_runtime_destroy(runtime, &error) != CIS_OK) {
        fprintf(stderr, "CIS dependency shutdown failed (key=%s)\n", error.message_key);
        exit_code = 1;
    }
    if (exit_code != 0 && status != CIS_OK)
        fprintf(stderr, "CIS stopped with status=%d\n", (int)status);
    return exit_code;
}
