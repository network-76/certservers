#define _POSIX_C_SOURCE 200809L
#include "certservers/platform/http/server.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define CIS_HTTP_HEADER_BUFFER_MAX 16384U
#define CIS_HTTP_WORKER_MAX 32U
#define CIS_HTTP_QUEUE_MAX 128U
#define CIS_HTTP_DEFAULT_TIMEOUT_SECONDS 5

typedef struct {
    int descriptor;
} cis_http_queue_item_t;

struct cis_http_server {
    char socket_path[sizeof(((struct sockaddr_un *)0)->sun_path)];
    unsigned int socket_mode;
    size_t worker_count;
    size_t queue_capacity;
    size_t max_body_size;
    cis_http_handler_fn handler;
    void *user_data;
    pthread_t *workers;
    cis_http_queue_item_t *queue;
    size_t queue_head;
    size_t queue_tail;
    size_t queue_count;
    pthread_mutex_t queue_mutex;
    pthread_cond_t queue_condition;
    atomic_int stopping;
    dev_t socket_device;
    ino_t socket_inode;
    int socket_created;
    int running;
    int run_called;
};

/* 比较两个 HTTP token 字符串，忽略 ASCII 大小写。 */
static int cis_http_equal_ci(const char *left, const char *right)
{
    while (*left != '\0' && *right != '\0') {
        if (tolower((unsigned char)*left) != tolower((unsigned char)*right))
            return 0;
        ++left;
        ++right;
    }
    return *left == '\0' && *right == '\0';
}

/* 查找缓冲区中的 CRLFCRLF 分隔符，不依赖 GNU 扩展。 */
static unsigned char *cis_http_find_header_end(unsigned char *data, size_t length)
{
    size_t i;
    if (length < 4U) return NULL;
    for (i = 0U; i <= length - 4U; ++i) {
        if (data[i] == '\r' && data[i + 1U] == '\n' &&
            data[i + 2U] == '\r' && data[i + 3U] == '\n')
            return data + i;
    }
    return NULL;
}

/* 发送完整缓冲区，处理 EINTR 和短写。 */
static int cis_http_send_all(int descriptor, const void *buffer, size_t length)
{
    const unsigned char *data = (const unsigned char *)buffer;
    size_t sent = 0U;
    while (sent < length) {
        ssize_t count = send(descriptor, data + sent, length - sent, MSG_NOSIGNAL);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return 0;
        sent += (size_t)count;
    }
    return 1;
}

/* 设置标准错误响应，避免解析错误细节泄漏到客户端。 */
static void cis_http_set_error(cis_http_response_t *response,
                               unsigned int code, const char *message)
{
    int length;
    memset(response, 0, sizeof(*response));
    response->status_code = code;
    (void)snprintf(response->content_type, sizeof(response->content_type),
                   "application/json; charset=utf-8");
    length = snprintf(response->body, sizeof(response->body),
                       "{\"error\":{\"code\":\"%s\"}}", message);
    if (length > 0 && (size_t)length < sizeof(response->body))
        response->body_length = (size_t)length;
}

/* 解析十进制 Content-Length，拒绝空值、符号、溢出和非数字字符。 */
static int cis_http_parse_length(const char *value, size_t maximum, size_t *out)
{
    size_t result = 0U;
    const unsigned char *cursor = (const unsigned char *)value;
    if (value == NULL || *value == '\0') return 0;
    while (*cursor != '\0') {
        unsigned int digit;
        if (*cursor < '0' || *cursor > '9') return 0;
        digit = (unsigned int)(*cursor - '0');
        if (result > maximum / 10U ||
            (result == maximum / 10U && digit > maximum % 10U)) return 0;
        result = result * 10U + digit;
        ++cursor;
    }
    *out = result;
    return 1;
}

/* 解析 HTTP 请求头；仅支持 HTTP/1.0、HTTP/1.1 和 Content-Length 请求体。 */
static int cis_http_parse_headers(unsigned char *buffer, size_t header_length,
                                  cis_http_request_t *request,
                                  size_t max_body, size_t *body_length)
{
    char *save = NULL;
    char *line;
    size_t content_length = 0U;
    int content_length_seen = 0;
    int transfer_encoding_seen = 0;
    int host_seen = 0;
    if (memchr(buffer, '\0', header_length) != NULL) return 0;
    {
        size_t i;
        for (i = 0U; i < header_length; ++i) {
            unsigned char ch = buffer[i];
            if ((ch < 0x20U && ch != '\r' && ch != '\n' && ch != '\t') ||
                ch == 0x7fU) return 0;
        }
    }
    buffer[header_length] = '\0';
    line = strtok_r((char *)buffer, "\r\n", &save);
    if (line == NULL) return 0;
    {
        char *first = strchr(line, ' ');
        char *second;
        if (first == NULL) return 0;
        *first++ = '\0';
        while (*first == ' ') ++first;
        second = strchr(first, ' ');
        if (second == NULL) return 0;
        *second++ = '\0';
        while (*second == ' ') ++second;
        if (strlen(line) >= sizeof(request->method) ||
            strlen(first) >= sizeof(request->target) ||
            strlen(second) >= sizeof(request->version) ||
            first[0] != '/' || strchr(first, '#') != NULL ||
            (strcmp(second, "HTTP/1.1") != 0 && strcmp(second, "HTTP/1.0") != 0))
            return 0;
        (void)snprintf(request->method, sizeof(request->method), "%s", line);
        (void)snprintf(request->target, sizeof(request->target), "%s", first);
        (void)snprintf(request->version, sizeof(request->version), "%s", second);
    }
    while ((line = strtok_r(NULL, "\r\n", &save)) != NULL) {
        char *colon = strchr(line, ':');
        char *value;
        size_t name_length;
        size_t value_length;
        if (colon == NULL || request->header_count >= CIS_HTTP_HEADER_COUNT_MAX)
            return 0;
        *colon = '\0';
        name_length = strlen(line);
        value = colon + 1;
        while (*value == ' ' || *value == '\t') ++value;
        value_length = strlen(value);
        while (value_length > 0U &&
               (value[value_length - 1U] == ' ' || value[value_length - 1U] == '\t'))
            value[--value_length] = '\0';
        if (name_length == 0U || name_length >= CIS_HTTP_HEADER_NAME_MAX ||
            value_length >= CIS_HTTP_HEADER_VALUE_MAX)
            return 0;
        {
            size_t i;
            for (i = 0U; i < name_length; ++i) {
                unsigned char ch = (unsigned char)line[i];
                if (!(isalnum(ch) || ch == '-' || ch == '_')) return 0;
            }
        }
        if (cis_http_equal_ci(line, "Content-Length")) {
            if (content_length_seen ||
                !cis_http_parse_length(value, max_body, &content_length))
                return 0;
            content_length_seen = 1;
        }
        if (cis_http_equal_ci(line, "Transfer-Encoding"))
            transfer_encoding_seen = 1;
        if (cis_http_equal_ci(line, "Host")) {
            if (host_seen || value_length == 0U) return 0;
            host_seen = 1;
        }
        (void)snprintf(request->headers[request->header_count].name,
                       sizeof(request->headers[request->header_count].name), "%s", line);
        (void)snprintf(request->headers[request->header_count].value,
                       sizeof(request->headers[request->header_count].value), "%s", value);
        request->header_count++;
    }
    if (transfer_encoding_seen ||
        (strcmp(request->version, "HTTP/1.1") == 0 && !host_seen)) return 0;
    *body_length = content_length_seen ? content_length : 0U;
    return 1;
}

/* 从连接读取完整请求；拒绝超限请求头、请求体和不支持的传输编码。 */
static int cis_http_read_request(int descriptor, size_t max_body,
                                 cis_http_request_t *request)
{
    unsigned char header_buffer[CIS_HTTP_HEADER_BUFFER_MAX + 1U];
    unsigned char chunk[4096];
    unsigned char *separator = NULL;
    size_t used = 0U, header_length, body_offset, body_length = 0U;
    struct timeval timeout = {CIS_HTTP_DEFAULT_TIMEOUT_SECONDS, 0};
    (void)setsockopt(descriptor, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    for (;;) {
        ssize_t count;
        separator = cis_http_find_header_end(header_buffer, used);
        if (separator != NULL) break;
        if (used >= CIS_HTTP_HEADER_BUFFER_MAX) return 0;
        count = recv(descriptor, header_buffer + used,
                     CIS_HTTP_HEADER_BUFFER_MAX - used, 0);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return 0;
        used += (size_t)count;
    }
    header_length = (size_t)(separator - header_buffer);
    body_offset = header_length + 4U;
    memset(request, 0, sizeof(*request));
    if (!cis_http_parse_headers(header_buffer, header_length, request,
                                max_body, &body_length))
        return 0;
    request->body_length = body_length;
    if (body_length > 0U) {
        size_t available = used > body_offset ? used - body_offset : 0U;
        size_t copied = available < body_length ? available : body_length;
        request->body = (unsigned char *)malloc(body_length);
        if (request->body == NULL) return 0;
        if (copied > 0U) memcpy(request->body, header_buffer + body_offset, copied);
        while (copied < body_length) {
            size_t wanted = body_length - copied;
            ssize_t count;
            if (wanted > sizeof(chunk)) wanted = sizeof(chunk);
            count = recv(descriptor, chunk, wanted, 0);
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) {
                free(request->body);
                request->body = NULL;
                return 0;
            }
            memcpy(request->body + copied, chunk, (size_t)count);
            copied += (size_t)count;
        }
    }
    (void)snprintf(request->peer_address, sizeof(request->peer_address), "local-socket");
    return 1;
}

/* 校验响应头字段，拒绝 CR/LF、控制字符和非法字段名。 */
static int cis_http_response_headers_valid(const cis_http_response_t *response)
{
    size_t i, j;
    if (response->header_count > CIS_HTTP_RESPONSE_HEADER_COUNT_MAX) return 0;
    for (i = 0U; i < response->header_count; ++i) {
        const char *name = response->headers[i].name;
        const unsigned char *value = (const unsigned char *)response->headers[i].value;
        if (memchr(name, '\0', CIS_HTTP_RESPONSE_HEADER_NAME_MAX) == NULL ||
            name[0] == '\0' ||
            memchr(value, '\0', CIS_HTTP_RESPONSE_HEADER_VALUE_MAX) == NULL) return 0;
        for (j = 0U; name[j] != '\0'; ++j) {
            unsigned char ch = (unsigned char)name[j];
            if (!((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
                  (ch >= '0' && ch <= '9') || ch == '-')) return 0;
        }
        for (j = 0U; value[j] != '\0'; ++j)
            if (value[j] < 0x20U || value[j] == 0x7fU) return 0;
    }
    return 1;
}

/* 将响应序列化为 HTTP/1.1；业务响应头经过严格校验后才会发送。 */
static void cis_http_write_response(int descriptor,
                                    const cis_http_response_t *response)
{
    char header[32768];
    const char *reason = "Internal Server Error";
    int length;
    size_t used, i;
    switch (response->status_code) {
    case 200U: reason = "OK"; break;
    case 201U: reason = "Created"; break;
    case 204U: reason = "No Content"; break;
    case 400U: reason = "Bad Request"; break;
    case 401U: reason = "Unauthorized"; break;
    case 403U: reason = "Forbidden"; break;
    case 404U: reason = "Not Found"; break;
    case 405U: reason = "Method Not Allowed"; break;
    case 409U: reason = "Conflict"; break;
    case 413U: reason = "Payload Too Large"; break;
    case 415U: reason = "Unsupported Media Type"; break;
    case 429U: reason = "Too Many Requests"; break;
    case 500U: reason = "Internal Server Error"; break;
    case 501U: reason = "Not Implemented"; break;
    case 503U: reason = "Service Unavailable"; break;
    default: break;
    }
    length = snprintf(header, sizeof(header),
        "HTTP/1.1 %u %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\n"
        "Cache-Control: no-store\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\n",
        response->status_code, reason,
        response->content_type[0] != '\0' ? response->content_type : "application/json",
        response->body_length);
    if (length <= 0 || (size_t)length >= sizeof(header)) return;
    used = (size_t)length;
    for (i = 0U; i < response->header_count; ++i) {
        length = snprintf(header + used, sizeof(header) - used, "%s: %s\r\n",
                          response->headers[i].name, response->headers[i].value);
        if (length <= 0 || (size_t)length >= sizeof(header) - used) return;
        used += (size_t)length;
    }
    if (used + 2U >= sizeof(header)) return;
    header[used++] = '\r';
    header[used++] = '\n';
    if (!cis_http_send_all(descriptor, header, used)) return;
    if (response->body_length > 0U)
        (void)cis_http_send_all(descriptor, response->body, response->body_length);
}

/* 处理一个已接收连接，确保请求体缓冲区在所有路径释放。 */
static void cis_http_process_connection(cis_http_server_t *server, int descriptor)
{
    cis_http_request_t request;
    cis_http_response_t response;
    struct timeval timeout = {CIS_HTTP_DEFAULT_TIMEOUT_SECONDS, 0};
    memset(&request, 0, sizeof(request));
    memset(&response, 0, sizeof(response));
    (void)setsockopt(descriptor, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
    if (!cis_http_read_request(descriptor, server->max_body_size, &request)) {
        cis_http_set_error(&response, 400U, "INVALID_HTTP_REQUEST");
    } else {
        response.status_code = 200U;
        (void)snprintf(response.content_type, sizeof(response.content_type),
                       "application/json; charset=utf-8");
        if (server->handler(&request, &response, server->user_data) != CIS_OK ||
            response.status_code < 100U || response.status_code > 599U ||
            response.body_length > sizeof(response.body) ||
            !cis_http_response_headers_valid(&response) ||
            memchr(response.content_type, '\0', sizeof(response.content_type)) == NULL ||
            (response.content_type[0] != '\0' &&
             (memchr(response.content_type, '\r', sizeof(response.content_type)) != NULL ||
              memchr(response.content_type, '\n', sizeof(response.content_type)) != NULL)))
            cis_http_set_error(&response, 500U, "INTERNAL_ERROR");
    }
    cis_http_write_response(descriptor, &response);
    free(request.body);
    (void)shutdown(descriptor, SHUT_RDWR);
    (void)close(descriptor);
}

/* 工作线程从有界队列取出连接并执行 HTTP 处理回调。 */
static void *cis_http_worker(void *argument)
{
    cis_http_server_t *server = (cis_http_server_t *)argument;
    for (;;) {
        int descriptor = -1;
        (void)pthread_mutex_lock(&server->queue_mutex);
        while (server->queue_count == 0U &&
               atomic_load(&server->stopping) == 0)
            (void)pthread_cond_wait(&server->queue_condition, &server->queue_mutex);
        if (server->queue_count == 0U && atomic_load(&server->stopping) != 0) {
            (void)pthread_mutex_unlock(&server->queue_mutex);
            break;
        }
        descriptor = server->queue[server->queue_head].descriptor;
        server->queue_head = (server->queue_head + 1U) % server->queue_capacity;
        server->queue_count--;
        (void)pthread_mutex_unlock(&server->queue_mutex);
        cis_http_process_connection(server, descriptor);
    }
    return NULL;
}

/* 将新连接加入工作队列；队列满时立即返回过载错误。 */
static int cis_http_enqueue(cis_http_server_t *server, int descriptor)
{
    int accepted = 0;
    (void)pthread_mutex_lock(&server->queue_mutex);
    if (server->queue_count < server->queue_capacity &&
        atomic_load(&server->stopping) == 0) {
        server->queue[server->queue_tail].descriptor = descriptor;
        server->queue_tail = (server->queue_tail + 1U) % server->queue_capacity;
        server->queue_count++;
        accepted = 1;
        (void)pthread_cond_signal(&server->queue_condition);
    }
    (void)pthread_mutex_unlock(&server->queue_mutex);
    return accepted;
}

/* 删除本进程创建且尚未被替换的 Unix 套接字文件。 */
static void cis_http_remove_socket(cis_http_server_t *server);

/* 创建 Unix 域监听套接字并记录文件身份，避免退出时误删被替换的路径。 */
static cis_status_t cis_http_open_listener(cis_http_server_t *server,
                                            int *out_descriptor)
{
    struct sockaddr_un address;
    struct stat info;
    int descriptor;
    if (out_descriptor != NULL) *out_descriptor = -1;
    if (out_descriptor == NULL) return CIS_ERR_INVALID_ARGUMENT;
    descriptor = socket(AF_UNIX, SOCK_STREAM, 0);
    if (descriptor < 0) return CIS_ERR_DEPENDENCY_UNAVAILABLE;
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    (void)snprintf(address.sun_path, sizeof(address.sun_path), "%s", server->socket_path);
    if (bind(descriptor, (struct sockaddr *)&address, sizeof(address)) != 0) {
        (void)close(descriptor);
        return CIS_ERR_DEPENDENCY_UNAVAILABLE;
    }
    if (lstat(server->socket_path, &info) == 0) {
        server->socket_device = info.st_dev;
        server->socket_inode = info.st_ino;
        server->socket_created = 1;
    }
    if (chmod(server->socket_path, (mode_t)server->socket_mode) != 0 ||
        listen(descriptor, (int)server->queue_capacity) != 0 ||
        !server->socket_created) {
        cis_http_remove_socket(server);
        (void)close(descriptor);
        return CIS_ERR_DEPENDENCY_UNAVAILABLE;
    }
    server->socket_device = info.st_dev;
    server->socket_inode = info.st_ino;
    server->socket_created = 1;
    *out_descriptor = descriptor;
    return CIS_OK;
}

/* 删除本进程创建且尚未被替换的 Unix 套接字文件。 */
static void cis_http_remove_socket(cis_http_server_t *server)
{
    struct stat info;
    if (server->socket_created &&
        lstat(server->socket_path, &info) == 0 &&
        info.st_dev == server->socket_device && info.st_ino == server->socket_inode)
        (void)unlink(server->socket_path);
    server->socket_created = 0;
}

/* 校验配置并创建 HTTP 服务对象。 */
cis_status_t cis_http_server_create(
    const cis_http_server_config_t *config, cis_http_handler_fn handler,
    void *user_data, cis_http_server_t **out_server)
{
    cis_http_server_t *server;
    size_t path_length;
    if (out_server != NULL) *out_server = NULL;
    if (config == NULL || handler == NULL || out_server == NULL ||
        config->socket_path == NULL || config->socket_path[0] != '/' ||
        config->worker_count == 0U || config->worker_count > CIS_HTTP_WORKER_MAX ||
        config->queue_capacity < config->worker_count ||
        config->queue_capacity > CIS_HTTP_QUEUE_MAX ||
        config->max_body_size == 0U || config->max_body_size > 1048576U ||
        (config->socket_mode & ~0777U) != 0U ||
        (config->socket_mode & 0007U) != 0U ||
        (config->socket_mode & 0111U) != 0U)
        return CIS_ERR_INVALID_ARGUMENT;
    path_length = strlen(config->socket_path);
    if (path_length >= sizeof(((struct sockaddr_un *)0)->sun_path))
        return CIS_ERR_INVALID_ARGUMENT;
    server = (cis_http_server_t *)calloc(1U, sizeof(*server));
    if (server == NULL) return CIS_ERR_RESOURCE_EXHAUSTED;
    (void)snprintf(server->socket_path, sizeof(server->socket_path), "%s",
                   config->socket_path);
    server->socket_mode = config->socket_mode;
    server->worker_count = config->worker_count;
    server->queue_capacity = config->queue_capacity;
    server->max_body_size = config->max_body_size;
    server->handler = handler;
    server->user_data = user_data;
    if (pthread_mutex_init(&server->queue_mutex, NULL) != 0) {
        free(server);
        return CIS_ERR_INTERNAL;
    }
    if (pthread_cond_init(&server->queue_condition, NULL) != 0) {
        (void)pthread_mutex_destroy(&server->queue_mutex);
        free(server);
        return CIS_ERR_INTERNAL;
    }
    server->workers = (pthread_t *)calloc(server->worker_count, sizeof(pthread_t));
    server->queue = (cis_http_queue_item_t *)calloc(
        server->queue_capacity, sizeof(cis_http_queue_item_t));
    if (server->workers == NULL || server->queue == NULL) {
        cis_http_server_destroy(server);
        return CIS_ERR_RESOURCE_EXHAUSTED;
    }
    atomic_init(&server->stopping, 0);
    *out_server = server;
    return CIS_OK;
}

/* 启动工作线程并循环接收连接；停止后等待所有已排队请求处理完成。 */
cis_status_t cis_http_server_run(cis_http_server_t *server)
{
    size_t started = 0U;
    int listener_fd = -1;
    cis_status_t status;
    if (server == NULL || server->running || server->run_called)
        return CIS_ERR_INVALID_STATE;
    server->running = 1;
    server->run_called = 1;
    status = cis_http_open_listener(server, &listener_fd);
    if (status != CIS_OK) {
        server->running = 0;
        return status;
    }
    for (started = 0U; started < server->worker_count; ++started) {
        if (pthread_create(&server->workers[started], NULL,
                           cis_http_worker, server) != 0) {
            atomic_store(&server->stopping, 1);
            break;
        }
    }
    if (started != server->worker_count) status = CIS_ERR_INTERNAL;
    else status = CIS_OK;
    while (status == CIS_OK && atomic_load(&server->stopping) == 0) {
        struct pollfd poll_descriptor;
        int ready;
        poll_descriptor.fd = listener_fd;
        poll_descriptor.events = POLLIN;
        poll_descriptor.revents = 0;
        ready = poll(&poll_descriptor, 1U, 500);
        if (ready < 0 && errno == EINTR) continue;
        if (ready < 0) {
            status = CIS_ERR_DEPENDENCY_UNAVAILABLE;
            break;
        }
        if (ready == 0) continue;
        if ((poll_descriptor.revents & POLLIN) != 0) {
            int descriptor = accept(listener_fd, NULL, NULL);
            if (descriptor < 0 && (errno == EINTR || errno == EAGAIN)) continue;
            if (descriptor < 0) {
                status = CIS_ERR_DEPENDENCY_UNAVAILABLE;
                break;
            }
            (void)fcntl(descriptor, F_SETFD, FD_CLOEXEC);
            if (!cis_http_enqueue(server, descriptor)) {
                cis_http_response_t response;
                cis_http_set_error(&response, 503U, "SERVER_BUSY");
                cis_http_write_response(descriptor, &response);
                (void)close(descriptor);
            }
        }
    }
    atomic_store(&server->stopping, 1);
    (void)pthread_mutex_lock(&server->queue_mutex);
    (void)pthread_cond_broadcast(&server->queue_condition);
    (void)pthread_mutex_unlock(&server->queue_mutex);
    if (listener_fd >= 0) {
        (void)close(listener_fd);
        listener_fd = -1;
    }
    while (started > 0U) {
        --started;
        (void)pthread_join(server->workers[started], NULL);
    }
    cis_http_remove_socket(server);
    server->running = 0;
    return status;
}

/* 设置停止标志并唤醒监听循环和全部工作线程。 */
void cis_http_server_stop(cis_http_server_t *server)
{
    if (server == NULL) return;
    atomic_store(&server->stopping, 1);
    (void)pthread_mutex_lock(&server->queue_mutex);
    (void)pthread_cond_broadcast(&server->queue_condition);
    (void)pthread_mutex_unlock(&server->queue_mutex);
}

/* 停止服务并释放线程队列、同步对象和配置内存。 */
void cis_http_server_destroy(cis_http_server_t *server)
{
    if (server == NULL) return;
    if (server->running) cis_http_server_stop(server);
    cis_http_remove_socket(server);
    free(server->workers);
    free(server->queue);
    (void)pthread_cond_destroy(&server->queue_condition);
    (void)pthread_mutex_destroy(&server->queue_mutex);
    memset(server, 0, sizeof(*server));
    free(server);
}

/* 按 HTTP 头字段名读取首个匹配值，字段名大小写不敏感。 */
const char *cis_http_request_header(const cis_http_request_t *request,
                                    const char *name)
{
    size_t i;
    if (request == NULL || name == NULL) return NULL;
    for (i = 0U; i < request->header_count; ++i)
        if (cis_http_equal_ci(request->headers[i].name, name))
            return request->headers[i].value;
    return NULL;
}
