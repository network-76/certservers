#ifndef EIDMP_WEBHOOK_RECEIVER_H
#define EIDMP_WEBHOOK_RECEIVER_H

#include <stddef.h>

#define VALUE_SIZE       256
#define URL_SIZE         512
#define BODY_SIZE        (64 * 1024)
#define PLAINTEXT_SIZE   (64 * 1024)
#define EVENT_ID_SIZE    128
#define MAX_SEEN_EVENTS  1024

/* 示例运行参数，全部由命令行传入，不做配置文件层 */
typedef struct {
    int  port;
    char app_key[VALUE_SIZE];
    char app_secret[VALUE_SIZE];
    char ack_url[URL_SIZE];
    char system_id[VALUE_SIZE];
    char seen_file[URL_SIZE];
} receiver_config_t;

/* 一次 HTTP 请求中与本示例有关的字段 */
typedef struct {
    char   method[16];
    char   path[URL_SIZE];
    char   app_key[VALUE_SIZE];
    char   body[BODY_SIZE + 1];
    size_t body_len;
} http_request_t;

/* 国密密文封装：SM4-CBC 加密 + HmacSM3 完整性校验 */
typedef struct {
    char iv[64];
    char ciphertext[BODY_SIZE];
    char mac[65];
} webhook_envelope_t;

typedef enum {
    CIPHER_OK = 0,
    CIPHER_FIELD_MISSING = -1,
    CIPHER_MAC_INVALID = -2,
    CIPHER_BASE64_INVALID = -3,
    CIPHER_DECRYPT_FAILED = -4,
    CIPHER_INTERNAL_ERROR = -5
} cipher_result_t;

/* http.c：示例所需的最小 HTTP 服务端与客户端能力 */
int http_listen(int port);
int http_read_request(int fd, http_request_t *req);
int http_send_response(int fd, int status, const char *reason);
int http_post_json(const char *url, const char *body);

/* cipher.c：派生子密钥、校验 HmacSM3、SM4-CBC 解密 */
cipher_result_t decrypt_webhook_payload(const webhook_envelope_t *envelope,
                                        const char *app_secret,
                                        unsigned char *out, size_t out_size,
                                        size_t *out_len);
const char *cipher_error_text(cipher_result_t result);

#endif
