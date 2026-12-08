#include "receiver.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#define HEADER_BUF_SIZE 8192

static void store_value(char *dest, size_t size, const char *src, size_t len)
{
    size_t n;

    if (len >= size) {
        len = size - 1;
    }
    memcpy(dest, src, len);
    dest[len] = '\0';

    n = strlen(dest);
    while (n > 0 && (dest[n - 1] == '\r' || dest[n - 1] == ' ' || dest[n - 1] == '\t')) {
        dest[--n] = '\0';
    }
}

/* 只取本示例需要的请求头，其余一律忽略 */
static void parse_header_line(http_request_t *req, const char *line, size_t len, size_t *content_length)
{
    const char *colon = memchr(line, ':', len);
    const char *value;
    size_t name_len;
    size_t value_len;

    if (colon == NULL) {
        return;
    }
    name_len = (size_t)(colon - line);
    value = colon + 1;
    value_len = len - name_len - 1;
    while (value_len > 0 && (*value == ' ' || *value == '\t')) {
        ++value;
        --value_len;
    }

#define HEADER_IS(name) (name_len == strlen(name) && strncasecmp(line, name, name_len) == 0)

    if (HEADER_IS("X-App-Key")) {
        store_value(req->app_key, sizeof(req->app_key), value, value_len);
    } else if (HEADER_IS("Content-Length")) {
        char buf[32];
        store_value(buf, sizeof(buf), value, value_len);
        *content_length = (size_t)strtoul(buf, NULL, 10);
    }

#undef HEADER_IS
}

int http_listen(int port)
{
    struct sockaddr_in addr;
    int reuse = 1;
    int fd = socket(AF_INET, SOCK_STREAM, 0);

    if (fd < 0) {
        perror("socket");
        return -1;
    }
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons((unsigned short)port);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 || listen(fd, 16) < 0) {
        perror("bind/listen");
        close(fd);
        return -1;
    }
    return fd;
}

int http_read_request(int fd, http_request_t *req)
{
    char header[HEADER_BUF_SIZE];
    char *header_end = NULL;
    char *line = NULL;
    char *save = NULL;
    size_t used = 0;
    size_t header_len;
    size_t body_prefix;
    size_t content_length = 0;
    char method[16];
    char path[URL_SIZE];

    /* 先收齐请求头，头部与正文以空行分隔 */
    while (header_end == NULL) {
        ssize_t n;

        if (used >= sizeof(header) - 1) {
            return -1;
        }
        n = recv(fd, header + used, sizeof(header) - 1 - used, 0);
        if (n <= 0) {
            return -1;
        }
        used += (size_t)n;
        header[used] = '\0';
        header_end = strstr(header, "\r\n\r\n");
    }
    header_len = (size_t)(header_end + 4 - header);
    body_prefix = used - header_len;
    if (body_prefix > BODY_SIZE) {
        return -1;
    }
    /* strtok_r 会改写 header，正文前缀必须先另存 */
    memcpy(req->body, header + header_len, body_prefix);
    req->body_len = body_prefix;

    line = strtok_r(header, "\r\n", &save);
    if (line == NULL || sscanf(line, "%15s %511s", method, path) != 2) {
        return -1;
    }
    snprintf(req->method, sizeof(req->method), "%s", method);
    snprintf(req->path, sizeof(req->path), "%s", path);

    while ((line = strtok_r(NULL, "\r\n", &save)) != NULL) {
        parse_header_line(req, line, strlen(line), &content_length);
    }

    if (content_length > BODY_SIZE || content_length < body_prefix) {
        return -1;
    }
    while (req->body_len < content_length) {
        ssize_t n = recv(fd, req->body + req->body_len, content_length - req->body_len, 0);
        if (n <= 0) {
            return -1;
        }
        req->body_len += (size_t)n;
    }
    req->body[req->body_len] = '\0';
    return 0;
}

int http_send_response(int fd, int status, const char *reason)
{
    char response[256];
    int len = snprintf(response, sizeof(response),
                       "HTTP/1.1 %d %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                       status, reason);
    size_t sent = 0;

    if (len < 0) {
        return -1;
    }
    while (sent < (size_t)len) {
        ssize_t n = send(fd, response + sent, (size_t)len - sent, 0);
        if (n <= 0) {
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
}

/* 向平台上报 ACK；示例只支持内网 http:// 明文地址 */
int http_post_json(const char *url, const char *body)
{
    const char *host_start;
    const char *slash;
    const char *colon;
    char hostport[VALUE_SIZE];
    char host[VALUE_SIZE];
    char port[16];
    char path[URL_SIZE];
    char request[2048];
    char response[256];
    struct addrinfo hints;
    struct addrinfo *result = NULL;
    struct addrinfo *it;
    size_t hostport_len;
    size_t sent = 0;
    ssize_t n;
    int status = 0;
    int len;
    int fd = -1;

    if (strncmp(url, "http://", 7) != 0) {
        fprintf(stderr, "ACK 地址仅支持 http:// 内网地址，当前为 %s\n", url);
        return -1;
    }
    host_start = url + 7;
    slash = strchr(host_start, '/');
    hostport_len = slash ? (size_t)(slash - host_start) : strlen(host_start);
    if (hostport_len == 0 || hostport_len >= sizeof(hostport)) {
        return -1;
    }
    memcpy(hostport, host_start, hostport_len);
    hostport[hostport_len] = '\0';
    snprintf(path, sizeof(path), "%s", slash ? slash : "/");

    colon = strrchr(hostport, ':');
    if (colon != NULL) {
        size_t host_len = (size_t)(colon - hostport);
        if (host_len == 0 || host_len >= sizeof(host)) {
            return -1;
        }
        memcpy(host, hostport, host_len);
        host[host_len] = '\0';
        snprintf(port, sizeof(port), "%s", colon + 1);
    } else {
        snprintf(host, sizeof(host), "%s", hostport);
        snprintf(port, sizeof(port), "80");
    }

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &result) != 0) {
        return -1;
    }
    for (it = result; it != NULL; it = it->ai_next) {
        fd = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
        if (fd < 0) {
            continue;
        }
        if (connect(fd, it->ai_addr, it->ai_addrlen) == 0) {
            break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(result);
    if (fd < 0) {
        return -1;
    }

    len = snprintf(request, sizeof(request),
                   "POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\n"
                   "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
                   path, host, strlen(body), body);
    if (len < 0 || (size_t)len >= sizeof(request)) {
        close(fd);
        return -1;
    }
    while (sent < (size_t)len) {
        n = send(fd, request + sent, (size_t)len - sent, 0);
        if (n <= 0) {
            close(fd);
            return -1;
        }
        sent += (size_t)n;
    }

    n = recv(fd, response, sizeof(response) - 1, 0);
    close(fd);
    if (n <= 0) {
        return -1;
    }
    response[n] = '\0';
    if (sscanf(response, "HTTP/1.%*d %d", &status) != 1) {
        return -1;
    }
    return (status >= 200 && status < 300) ? 0 : -1;
}
