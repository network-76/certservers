#define _POSIX_C_SOURCE 200809L
#include "certservers/api/health.h"
#include "certservers/http/server.h"

#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

/* 在独立线程中运行服务，模拟生产主线程的阻塞运行方式。 */
static void *http_test_run_server(void *argument)
{
    (void)cis_http_server_run((cis_http_server_t *)argument);
    return NULL;
}

/* 等待 Unix 套接字创建完成；超时则让测试明确失败。 */
static int http_test_wait_socket(const char *path)
{
    struct sockaddr_un address;
    struct timespec delay = {0, 100000000L};
    unsigned int attempt;
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    (void)snprintf(address.sun_path, sizeof(address.sun_path), "%s", path);
    for (attempt = 0U; attempt < 50U; ++attempt) {
        int descriptor = socket(AF_UNIX, SOCK_STREAM, 0);
        if (descriptor >= 0) {
            if (connect(descriptor, (struct sockaddr *)&address,
                        sizeof(address)) == 0) {
                close(descriptor);
                return 1;
            }
            close(descriptor);
        }
        (void)nanosleep(&delay, NULL);
    }
    return 0;
}

/* 连接本地 Unix 套接字并发送完整 HTTP 请求。 */
static int http_test_request(const char *path, const char *request,
                             char *response, size_t capacity)
{
    struct sockaddr_un address;
    size_t sent = 0U, received = 0U;
    int descriptor = socket(AF_UNIX, SOCK_STREAM, 0);
    if (descriptor < 0) return 0;
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    (void)snprintf(address.sun_path, sizeof(address.sun_path), "%s", path);
    if (connect(descriptor, (struct sockaddr *)&address, sizeof(address)) != 0) {
        close(descriptor);
        return 0;
    }
    while (sent < strlen(request)) {
        ssize_t count = send(descriptor, request + sent, strlen(request) - sent, 0);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) { close(descriptor); return 0; }
        sent += (size_t)count;
    }
    while (received + 1U < capacity) {
        ssize_t count = recv(descriptor, response + received,
                             capacity - received - 1U, 0);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) break;
        received += (size_t)count;
    }
    response[received] = '\0';
    close(descriptor);
    return received > 0U;
}

/* 验证 HTTP 服务解析请求头并将请求分派给健康检查路由。 */
int main(void)
{
    char socket_path[100];
    char response[4096];
    cis_http_server_config_t config;
    cis_api_health_state_t health = {0};
    cis_http_server_t *server = NULL;
    pthread_t thread;
    cis_status_t status;
    int result = 1;
    int thread_started = 0;
    (void)snprintf(socket_path, sizeof(socket_path),
                   "/tmp/cis-http-test-%ld.sock", (long)getpid());
    memset(&config, 0, sizeof(config));
    config.socket_path = socket_path;
    config.socket_mode = 0600U;
    config.worker_count = 2U;
    config.queue_capacity = 8U;
    config.max_body_size = 1024U;
    status = cis_http_server_create(&config, cis_api_health_handle,
                                    &health, &server);
    if (status != CIS_OK) {
        fprintf(stderr, "create HTTP server failed: %d\n", (int)status);
        return 1;
    }
    if (pthread_create(&thread, NULL, http_test_run_server, server) != 0) {
        fputs("HTTP server thread did not start\n", stderr);
        goto cleanup;
    }
    thread_started = 1;
    if (!http_test_wait_socket(socket_path)) {
        fputs("HTTP listener did not start\n", stderr);
        cis_http_server_stop(server);
        (void)pthread_join(thread, NULL);
        thread_started = 0;
        goto cleanup;
    }
    if (!http_test_request(socket_path,
        "GET /api/v1/health/live HTTP/1.1\r\nHost: localhost\r\n\r\n",
        response, sizeof(response)) ||
        strstr(response, "200 OK") == NULL ||
        strstr(response, "{\"status\":\"alive\"}") == NULL) {
        fputs("liveness request failed\n", stderr);
        cis_http_server_stop(server);
        (void)pthread_join(thread, NULL);
        thread_started = 0;
        goto cleanup;
    }
    if (!http_test_request(socket_path,
        "GET /api/v1/health/ready HTTP/1.1\r\nHost: localhost\r\n\r\n",
        response, sizeof(response)) ||
        strstr(response, "503 Service Unavailable") == NULL ||
        strstr(response, "not_ready") == NULL) {
        fputs("readiness must fail closed before dependencies are initialized\n", stderr);
        cis_http_server_stop(server);
        (void)pthread_join(thread, NULL);
        thread_started = 0;
        goto cleanup;
    }
    health.dependencies_ready = 1;
    if (!http_test_request(socket_path,
        "GET /api/v1/health/ready HTTP/1.1\r\nHost: localhost\r\n\r\n",
        response, sizeof(response)) ||
        strstr(response, "200 OK") == NULL ||
        strstr(response, "\"ready\"") == NULL) {
        fputs("readiness did not reflect initialized dependencies\n", stderr);
        cis_http_server_stop(server);
        (void)pthread_join(thread, NULL);
        thread_started = 0;
        goto cleanup;
    }
    health.dependencies_ready = 0;
    if (!http_test_request(socket_path,
        "POST /api/v1/health/live HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
        response, sizeof(response)) || strstr(response, "405 Method Not Allowed") == NULL) {
        fputs("health probe accepted an unsupported method\n", stderr);
        cis_http_server_stop(server);
        (void)pthread_join(thread, NULL);
        thread_started = 0;
        goto cleanup;
    }
    if (!http_test_request(socket_path,
        "GET /unknown HTTP/1.1\r\nHost: localhost\r\n\r\n",
        response, sizeof(response)) || strstr(response, "404 Not Found") == NULL) {
        fputs("unknown route was not rejected\n", stderr);
        cis_http_server_stop(server);
        (void)pthread_join(thread, NULL);
        thread_started = 0;
        goto cleanup;
    }
    result = 0;
    cis_http_server_stop(server);
    (void)pthread_join(thread, NULL);
    thread_started = 0;
cleanup:
    if (thread_started) {
        cis_http_server_stop(server);
        (void)pthread_join(thread, NULL);
    }
    cis_http_server_destroy(server);
    if (access(socket_path, F_OK) == 0) {
        fputs("HTTP socket path was not cleaned up\n", stderr);
        result = 1;
    }
    return result;
}
