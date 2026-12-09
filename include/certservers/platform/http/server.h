/*
 * 中文接口说明：CIS HTTP/1.1 Unix 域套接字服务。
 * 服务仅处理单请求/单连接并强制 Connection: close；采用有界工作线程队列，
 * 请求体、请求头和连接等待均有上限。业务路由由上层回调实现。
 */
#ifndef CERTSERVERS_PLATFORM_HTTP_SERVER_H
#define CERTSERVERS_PLATFORM_HTTP_SERVER_H

#include <stddef.h>
#include <stdint.h>

#include "certservers/common/status.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CIS_HTTP_METHOD_MAX 8U
#define CIS_HTTP_TARGET_MAX 2048U
#define CIS_HTTP_HEADER_COUNT_MAX 32U
#define CIS_HTTP_HEADER_NAME_MAX 64U
#define CIS_HTTP_HEADER_VALUE_MAX 1024U
#define CIS_HTTP_RESPONSE_BODY_MAX 65536U
#define CIS_HTTP_RESPONSE_HEADER_COUNT_MAX 8U
#define CIS_HTTP_RESPONSE_HEADER_NAME_MAX 64U
#define CIS_HTTP_RESPONSE_HEADER_VALUE_MAX 2048U

typedef struct cis_http_server cis_http_server_t;

typedef struct {
    char method[CIS_HTTP_METHOD_MAX];
    char target[CIS_HTTP_TARGET_MAX];
    char version[16];
    size_t header_count;
    struct {
        char name[CIS_HTTP_HEADER_NAME_MAX];
        char value[CIS_HTTP_HEADER_VALUE_MAX];
    } headers[CIS_HTTP_HEADER_COUNT_MAX];
    unsigned char *body;
    size_t body_length;
    char peer_address[64];
} cis_http_request_t;

typedef struct {
    unsigned int status_code;
    char content_type[128];
    char body[CIS_HTTP_RESPONSE_BODY_MAX];
    size_t body_length;
    size_t header_count;
    struct {
        char name[CIS_HTTP_RESPONSE_HEADER_NAME_MAX];
        char value[CIS_HTTP_RESPONSE_HEADER_VALUE_MAX];
    } headers[CIS_HTTP_RESPONSE_HEADER_COUNT_MAX];
} cis_http_response_t;

typedef struct {
    const char *socket_path;
    unsigned int socket_mode;
    size_t worker_count;
    size_t queue_capacity;
    size_t max_body_size;
} cis_http_server_config_t;

/* 路由回调必须线程安全；请求对象仅在本次回调期间有效。 */
typedef cis_status_t (*cis_http_handler_fn)(
    const cis_http_request_t *request,
    cis_http_response_t *response,
    void *user_data);

/* 创建服务对象并复制配置；不创建套接字或启动线程。 */
cis_status_t cis_http_server_create(
    const cis_http_server_config_t *config,
    cis_http_handler_fn handler,
    void *user_data,
    cis_http_server_t **out_server);

/* 阻塞运行服务直到 stop 或监听错误；同一服务对象只允许调用一次。 */
cis_status_t cis_http_server_run(cis_http_server_t *server);

/* 请求服务停止；可从信号处理之外的其他线程调用。 */
void cis_http_server_stop(cis_http_server_t *server);

/* 在 run 已返回后停止并释放服务资源；不得与 run 并发销毁；允许传入 NULL。 */
void cis_http_server_destroy(cis_http_server_t *server);

/* 按名称大小写不敏感地读取请求头；不存在时返回 NULL。 */
const char *cis_http_request_header(
    const cis_http_request_t *request, const char *name);

#ifdef __cplusplus
}
#endif
#endif
