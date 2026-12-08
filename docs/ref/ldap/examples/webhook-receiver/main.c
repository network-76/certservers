#include "receiver.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop = 0;

/* 内存表加速判重，磁盘文件保证重启后仍能识别重放的旧事件 */
static char g_seen[MAX_SEEN_EVENTS][EVENT_ID_SIZE];
static int g_seen_count = 0;
static int g_seen_pos = 0;

static void on_signal(int sig)
{
    (void)sig;
    g_stop = 1;
}

static void usage(const char *prog)
{
    printf("用法：%s --app-key <AppKey> --app-secret <AppSecret> [选项]\n", prog);
    printf("\n选项：\n");
    printf("  --port <端口>        监听端口，默认 9000\n");
    printf("  --app-key <值>       平台【接入管理】凭据弹窗中的 AppKey（必填）\n");
    printf("  --app-secret <值>    平台【接入管理】凭据弹窗中的 AppSecret（必填）\n");
    printf("  --ack-url <地址>     平台 ACK 接口，默认 http://127.0.0.1:18080/identity-api/v1/sync/events/ack\n");
    printf("  --system-id <标识>   回执中的接收方标识，设备扇出事件建议与平台登记的 app_id 一致（默认 receiver_demo）\n");
    printf("  --seen-file <路径>   已处理事件记录文件，默认 ./processed_events.log\n");
    printf("  --help               打印本说明\n");
}

static void set_string(char *dest, size_t size, const char *value)
{
    snprintf(dest, size, "%s", value);
}

static int parse_args(int argc, char **argv, receiver_config_t *cfg)
{
    int i;

    memset(cfg, 0, sizeof(*cfg));
    cfg->port = 9000;
    set_string(cfg->ack_url, sizeof(cfg->ack_url),
               "http://127.0.0.1:18080/identity-api/v1/sync/events/ack");
    set_string(cfg->system_id, sizeof(cfg->system_id), "receiver_demo");
    set_string(cfg->seen_file, sizeof(cfg->seen_file), "processed_events.log");

    for (i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--help") == 0) {
            usage(argv[0]);
            return 1;
        }
        if (i + 1 >= argc) {
            fprintf(stderr, "参数 %s 缺少取值\n", argv[i]);
            return -1;
        }
        if (strcmp(argv[i], "--port") == 0) {
            cfg->port = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--app-key") == 0) {
            set_string(cfg->app_key, sizeof(cfg->app_key), argv[++i]);
        } else if (strcmp(argv[i], "--app-secret") == 0) {
            set_string(cfg->app_secret, sizeof(cfg->app_secret), argv[++i]);
        } else if (strcmp(argv[i], "--ack-url") == 0) {
            set_string(cfg->ack_url, sizeof(cfg->ack_url), argv[++i]);
        } else if (strcmp(argv[i], "--system-id") == 0) {
            set_string(cfg->system_id, sizeof(cfg->system_id), argv[++i]);
        } else if (strcmp(argv[i], "--seen-file") == 0) {
            set_string(cfg->seen_file, sizeof(cfg->seen_file), argv[++i]);
        } else {
            fprintf(stderr, "未知参数：%s\n", argv[i]);
            return -1;
        }
    }

    if (cfg->app_key[0] == '\0' || cfg->app_secret[0] == '\0') {
        fprintf(stderr, "必须提供 --app-key 与 --app-secret\n");
        usage(argv[0]);
        return -1;
    }
    if (cfg->port <= 0 || cfg->port > 65535) {
        fprintf(stderr, "监听端口不合法：%d\n", cfg->port);
        return -1;
    }
    return 0;
}

/* 示例轻量读取扁平 JSON 字符串字段，支持简单转义字符，避免引入第三方解析库 */
static int json_string_field(const char *json, const char *key, char *out, size_t out_size)
{
    char pattern[VALUE_SIZE];
    const char *p;
    size_t used = 0;

    if (!json || !key || !out || out_size == 0) {
        return -1;
    }
    if (snprintf(pattern, sizeof(pattern), "\"%s\"", key) < 0) {
        return -1;
    }
    p = strstr(json, pattern);
    if (p == NULL) {
        return -1;
    }
    p = strchr(p + strlen(pattern), ':');
    if (p == NULL) {
        return -1;
    }
    ++p;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') {
        ++p;
    }
    if (*p != '"') {
        return -1;
    }
    ++p;
    while (*p != '\0' && *p != '"') {
        char ch = *p++;
        if (ch == '\\' && *p != '\0') {
            ch = *p++;
        }
        if (used + 1 < out_size) {
            out[used++] = ch;
        }
    }
    if (*p != '"') {
        return -1;
    }
    out[used] = '\0';
    return 0;
}

/* 读取扁平 JSON 整数字段 */
static long long json_int_field(const char *json, const char *key, long long fallback)
{
    char pattern[VALUE_SIZE];
    const char *p;
    char *end = NULL;
    long long value;

    if (!json || !key) {
        return fallback;
    }
    if (snprintf(pattern, sizeof(pattern), "\"%s\"", key) < 0) {
        return fallback;
    }
    p = strstr(json, pattern);
    if (p == NULL) {
        return fallback;
    }
    p = strchr(p + strlen(pattern), ':');
    if (p == NULL) {
        return fallback;
    }
    ++p;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') {
        ++p;
    }
    value = strtoll(p, &end, 10);
    return (end == p) ? fallback : value;
}

/* 读取扁平 JSON 简单数组字面量（如 groups / member_device_uuids） */
static int json_array_raw_field(const char *json, const char *key, char *out, size_t out_size)
{
    char pattern[VALUE_SIZE];
    const char *p;
    const char *start;
    int in_string = 0;
    size_t len;

    if (!json || !key || !out || out_size < 3) {
        return -1;
    }
    if (snprintf(pattern, sizeof(pattern), "\"%s\"", key) < 0) {
        return -1;
    }
    p = strstr(json, pattern);
    if (p == NULL) {
        return -1;
    }
    p = strchr(p + strlen(pattern), ':');
    if (p == NULL) {
        return -1;
    }
    ++p;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') {
        ++p;
    }
    if (*p != '[') {
        return -1;
    }
    start = p++;
    while (*p != '\0') {
        if (*p == '\\' && in_string && p[1] != '\0') {
            p += 2;
            continue;
        }
        if (*p == '"') {
            in_string = !in_string;
        } else if (*p == ']' && !in_string) {
            len = (size_t)(p - start + 1);
            if (len >= out_size) {
                len = out_size - 1;
            }
            memcpy(out, start, len);
            out[len] = '\0';
            return 0;
        }
        ++p;
    }
    return -1;
}

/* 按 object_type / event_type 分发解析并演示业务动作（用户、部门、用户组、受控设备、设备组） */
static void dispatch_event_summary(const char *plaintext, const char *event_type,
                                   const char *object_type, const char *object_id,
                                   const char *operation)
{
    const char *data_json = strstr(plaintext, "\"data\"");
    if (data_json == NULL) {
        data_json = plaintext;
    }

    if (strcmp(object_type, "device") == 0 || strncmp(event_type, "device.", 7) == 0) {
        char uuid[VALUE_SIZE] = "";
        char name[VALUE_SIZE] = "";
        char category[VALUE_SIZE] = "";
        char mac[64] = "";
        char aux_macs[512] = "[]";
        char os_name[VALUE_SIZE] = "";
        char owner_user_id[VALUE_SIZE] = "";
        char owner_type[64] = "";
        char status[64] = "";
        char groups[512] = "[]";

        (void)json_string_field(data_json, "device_uuid", uuid, sizeof(uuid));
        (void)json_string_field(data_json, "device_name", name, sizeof(name));
        (void)json_string_field(data_json, "category_code", category, sizeof(category));
        (void)json_string_field(data_json, "mac_address", mac, sizeof(mac));
        (void)json_array_raw_field(data_json, "auxiliary_macs", aux_macs, sizeof(aux_macs));
        (void)json_string_field(data_json, "os_name", os_name, sizeof(os_name));
        (void)json_string_field(data_json, "owner_user_id", owner_user_id, sizeof(owner_user_id));
        (void)json_string_field(data_json, "ownership_type", owner_type, sizeof(owner_type));
        (void)json_string_field(data_json, "status", status, sizeof(status));
        (void)json_array_raw_field(data_json, "groups", groups, sizeof(groups));

        printf("[受控设备事件] uuid=%s name=%s category=%s fixed_mac=%s aux_macs=%s os=%s owner_user_id=%s ownership=%s status=%s groups=%s\n",
               uuid[0] ? uuid : object_id,
               name[0] ? name : "-",
               category[0] ? category : "-",
               mac[0] ? mac : "-",
               aux_macs,
               os_name[0] ? os_name : "-",
               owner_user_id[0] ? owner_user_id : "-",
               owner_type[0] ? owner_type : "-",
               status[0] ? status : "-",
               groups);

        if (strcmp(event_type, "device.deleted") == 0 || strcmp(operation, "DELETE") == 0) {
            printf("[业务处理示例] 受控设备已删除 -> 清理本地设备档案，撤销该设备固定MAC与全部辅助MAC的网络准入授权并触发在线终端下线\n");
        } else if (status[0] != '\0' && strcasecmp(status, "ACTIVE") != 0) {
            printf("[业务处理示例] 受控设备状态变更为 %s -> 撤销该设备固定MAC与全部辅助MAC的网络准入授权并触发在线终端下线\n", status);
        } else {
            printf("[业务处理示例] 受控设备状态正常 (ACTIVE) -> 覆写本地设备缓存（含固定MAC与全部辅助MAC准入映射）并刷新设备组策略\n");
        }
        return;
    }

    if (strcmp(object_type, "group") == 0 || strncmp(event_type, "group.", 6) == 0) {
        char code[VALUE_SIZE] = "";
        char name[VALUE_SIZE] = "";
        char desc[VALUE_SIZE] = "";
        char members[1024] = "[]";
        long long group_id = json_int_field(data_json, "group_id", 0);
        long long status = json_int_field(data_json, "status", 1);

        (void)json_string_field(data_json, "group_code", code, sizeof(code));
        (void)json_string_field(data_json, "group_name", name, sizeof(name));
        (void)json_string_field(data_json, "description", desc, sizeof(desc));
        (void)json_array_raw_field(data_json, "member_users", members, sizeof(members));

        printf("[用户组事件] group_id=%lld group_code=%s group_name=%s status=%lld description=%s members=%s\n",
               group_id,
               code[0] ? code : object_id,
               name[0] ? name : "-",
               status,
               desc[0] ? desc : "-",
               members);

        if (strcmp(event_type, "group.deleted") == 0 || strcmp(operation, "DELETE") == 0) {
            printf("[业务处理示例] 用户组已删除 -> 移除本地用户组及关联的权限映射\n");
        } else if (strcmp(event_type, "group.members_changed") == 0) {
            printf("[业务处理示例] 用户组成员已变更 -> 全量覆写本地用户名成员列表并重算权限与在线会话策略\n");
        } else {
            printf("[业务处理示例] 用户组资料已变更 -> 更新本地用户组元数据缓存\n");
        }
        return;
    }

    if (strcmp(object_type, "device_group") == 0 || strncmp(event_type, "device_group.", 13) == 0) {
        char code[VALUE_SIZE] = "";
        char name[VALUE_SIZE] = "";
        char desc[VALUE_SIZE] = "";
        char members[1024] = "[]";
        long long status = json_int_field(data_json, "status", 1);

        (void)json_string_field(data_json, "group_code", code, sizeof(code));
        (void)json_string_field(data_json, "group_name", name, sizeof(name));
        (void)json_string_field(data_json, "description", desc, sizeof(desc));
        (void)json_array_raw_field(data_json, "member_device_uuids", members, sizeof(members));

        printf("[设备组事件] group_code=%s group_name=%s status=%lld description=%s members=%s\n",
               code[0] ? code : object_id,
               name[0] ? name : "-",
               status,
               desc[0] ? desc : "-",
               members);

        if (strcmp(event_type, "device_group.deleted") == 0 || strcmp(operation, "DELETE") == 0) {
            printf("[业务处理示例] 设备组已删除 -> 移除本地设备组及关联策略映射\n");
        } else if (strcmp(event_type, "device_group.members_changed") == 0) {
            printf("[业务处理示例] 设备组成员已变更 -> 全量覆写本地成员列表并重算终端准入策略\n");
        } else {
            printf("[业务处理示例] 设备组资料已变更 -> 更新本地设备组元数据缓存\n");
        }
        return;
    }

    if (strcmp(object_type, "user") == 0 || strncmp(event_type, "user.", 5) == 0) {
        char user_id[VALUE_SIZE] = "";
        char username[VALUE_SIZE] = "";
        char display_name[VALUE_SIZE] = "";
        char eff_status[64] = "";

        (void)json_string_field(data_json, "user_id", user_id, sizeof(user_id));
        (void)json_string_field(data_json, "username", username, sizeof(username));
        (void)json_string_field(data_json, "display_name", display_name, sizeof(display_name));
        (void)json_string_field(data_json, "effective_status", eff_status, sizeof(eff_status));
        printf("[用户事件] user_id=%s username=%s display_name=%s effective_status=%s\n",
               user_id[0] ? user_id : (object_id[0] ? object_id : "-"),
               username[0] ? username : "-",
               display_name[0] ? display_name : "-",
               eff_status[0] ? eff_status : "-");
        return;
    }

    if (strcmp(object_type, "department") == 0 || strncmp(event_type, "dept.", 5) == 0) {
        char dept_code[VALUE_SIZE] = "";
        char dept_name[VALUE_SIZE] = "";

        (void)json_string_field(data_json, "dept_code", dept_code, sizeof(dept_code));
        (void)json_string_field(data_json, "dept_name", dept_name, sizeof(dept_name));
        printf("[部门事件] dept_code=%s dept_name=%s\n",
               dept_code[0] ? dept_code : "-",
               dept_name[0] ? dept_name : "-");
        return;
    }

    printf("[通用事件] object_type=%s object_id=%s operation=%s\n",
           object_type[0] ? object_type : "-",
           object_id[0] ? object_id : "-",
           operation[0] ? operation : "-");
}

static int already_seen(const char *event_id)
{
    int i;

    for (i = 0; i < g_seen_count; ++i) {
        if (strcmp(g_seen[i], event_id) == 0) {
            return 1;
        }
    }
    return 0;
}

static void remember_event(const char *event_id)
{
    snprintf(g_seen[g_seen_pos], EVENT_ID_SIZE, "%s", event_id);
    g_seen_pos = (g_seen_pos + 1) % MAX_SEEN_EVENTS;
    if (g_seen_count < MAX_SEEN_EVENTS) {
        ++g_seen_count;
    }
}

static void load_seen(const char *path)
{
    char line[EVENT_ID_SIZE];
    FILE *fp = fopen(path, "r");

    if (fp == NULL) {
        return;
    }
    while (fgets(line, sizeof(line), fp) != NULL) {
        line[strcspn(line, "\r\n")] = '\0';
        if (line[0] != '\0' && !already_seen(line)) {
            remember_event(line);
        }
    }
    fclose(fp);
}

static int persist_event(const char *path, const char *event_id)
{
    FILE *fp = fopen(path, "a");

    if (fp == NULL) {
        return -1;
    }
    if (fprintf(fp, "%s\n", event_id) < 0) {
        fclose(fp);
        return -1;
    }
    fclose(fp);
    return 0;
}

static void handle_request(int fd, const receiver_config_t *cfg)
{
    static http_request_t req;
    static webhook_envelope_t envelope;
    static unsigned char plaintext[PLAINTEXT_SIZE + 1];
    cipher_result_t result;
    char event_id[EVENT_ID_SIZE];
    char event_type[VALUE_SIZE] = "";
    char object_type[64] = "";
    char object_id[VALUE_SIZE] = "";
    char operation[64] = "";
    char ack[1024];
    long long version;
    long long processed_time;
    size_t plaintext_len = 0;
    int duplicate;
    int len;

    memset(&req, 0, sizeof(req));
    memset(&envelope, 0, sizeof(envelope));
    if (http_read_request(fd, &req) != 0) {
        http_send_response(fd, 400, "Bad Request");
        return;
    }
    if (strcmp(req.method, "POST") != 0) {
        http_send_response(fd, 405, "Method Not Allowed");
        return;
    }
    if (strcmp(req.app_key, cfg->app_key) != 0) {
        fprintf(stderr, "拒绝推送：X-App-Key 与本机登记的 AppKey 不一致\n");
        http_send_response(fd, 401, "Unauthorized");
        return;
    }

    if (json_string_field(req.body, "iv", envelope.iv, sizeof(envelope.iv)) != 0 ||
        json_string_field(req.body, "ciphertext", envelope.ciphertext, sizeof(envelope.ciphertext)) != 0 ||
        json_string_field(req.body, "mac", envelope.mac, sizeof(envelope.mac)) != 0) {
        fprintf(stderr, "拒绝推送：密文报文缺少 iv / ciphertext / mac\n");
        http_send_response(fd, 400, "Bad Envelope");
        return;
    }
    result = decrypt_webhook_payload(&envelope, cfg->app_secret,
                                     plaintext, sizeof(plaintext), &plaintext_len);
    if (result != CIPHER_OK) {
        fprintf(stderr, "拒绝推送：%s\n", cipher_error_text(result));
        http_send_response(fd, 401, "Unauthorized");
        return;
    }
    if (json_string_field((const char *)plaintext, "event_id", event_id, sizeof(event_id)) != 0) {
        fprintf(stderr, "解密后的事件报文缺少 event_id\n");
        http_send_response(fd, 400, "Missing event_id");
        return;
    }

    (void)json_string_field((const char *)plaintext, "event_type", event_type, sizeof(event_type));
    (void)json_string_field((const char *)plaintext, "object_type", object_type, sizeof(object_type));
    (void)json_string_field((const char *)plaintext, "object_id", object_id, sizeof(object_id));
    (void)json_string_field((const char *)plaintext, "operation", operation, sizeof(operation));
    version = json_int_field((const char *)plaintext, "object_version", 0);
    duplicate = already_seen(event_id);

    printf("\n===== 收到变更推送事件 =====\n%s\n", (const char *)plaintext);
    printf("event_id=%s event_type=%s object_type=%s object_id=%s operation=%s object_version=%lld %s\n",
           event_id,
           event_type[0] ? event_type : "-",
           object_type[0] ? object_type : "-",
           object_id[0] ? object_id : "-",
           operation[0] ? operation : "-",
           version,
           duplicate ? "(重复投递，幂等跳过业务处理)" : "");

    /* 先本地处理并落地幂等记录再回报成功，避免数据未记录却已确认 */
    if (!duplicate) {
        dispatch_event_summary((const char *)plaintext, event_type, object_type, object_id, operation);
        if (persist_event(cfg->seen_file, event_id) != 0) {
            fprintf(stderr, "已处理事件记录落盘失败：%s\n", cfg->seen_file);
            http_send_response(fd, 500, "Persist Failed");
            return;
        }
        remember_event(event_id);
    }
    fflush(stdout);

    processed_time = (long long)time(NULL) * 1000;
    len = snprintf(ack, sizeof(ack),
                   "{\"event_id\":\"%s\",\"system_id\":\"%s\",\"result\":\"SUCCESS\","
                   "\"processed_version\":%lld,\"processed_time\":%lld}",
                   event_id, cfg->system_id, version, processed_time);
    if (len < 0 || (size_t)len >= sizeof(ack)) {
        http_send_response(fd, 500, "ACK Build Failed");
        return;
    }
    /* ACK 失败时返回 5xx，平台会重投该事件，由幂等记录兜住重复处理 */
    if (http_post_json(cfg->ack_url, ack) != 0) {
        fprintf(stderr, "ACK 上报失败：%s\n", cfg->ack_url);
        http_send_response(fd, 500, "ACK Failed");
        return;
    }
    printf("已上报 ACK：%s\n", cfg->ack_url);
    fflush(stdout);
    http_send_response(fd, 200, "OK");
}

int main(int argc, char **argv)
{
    receiver_config_t cfg;
    int server;
    int rc = parse_args(argc, argv, &cfg);

    if (rc > 0) {
        return 0;
    }
    if (rc < 0) {
        return 1;
    }

    load_seen(cfg.seen_file);
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    signal(SIGPIPE, SIG_IGN);

    server = http_listen(cfg.port);
    if (server < 0) {
        return 1;
    }
    printf("事件接收示例已启动：0.0.0.0:%d，AppKey=%s，ACK=%s\n",
           cfg.port, cfg.app_key, cfg.ack_url);
    printf("支持事件类型：用户 (user.*) / 部门 (dept.*) / 用户组 (group.*) / 受控设备 (device.*) / 设备组 (device_group.*)\n");
    printf("报文保护：SM4-CBC + HmacSM3，密钥复用 AppSecret；幂等记录：%s\n", cfg.seen_file);
    fflush(stdout);

    while (!g_stop) {
        int fd = accept(server, NULL, NULL);
        if (fd < 0) {
            if (errno == EINTR) {
                continue;
            }
            perror("accept");
            break;
        }
        handle_request(fd, &cfg);
        close(fd);
    }

    close(server);
    printf("已停止接收\n");
    return 0;
}
