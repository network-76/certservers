#include "receiver.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <stdio.h>
#include <string.h>

#define SM4_KEY_LEN 16
#define SM4_IV_LEN  16
#define SM3_LEN     32
#define MAC_HEX_LEN (SM3_LEN * 2)

/* 必须与平台 crypto/webhook_cipher.go 中的派生标签完全一致 */
static const char ENC_LABEL[] = "EIDMP-WEBHOOK-ENC-V1";
static const char MAC_LABEL[] = "EIDMP-WEBHOOK-MAC-V1";

static void derive_keys(const char *app_secret, unsigned char enc_key[SM4_KEY_LEN],
                        unsigned char mac_key[SM3_LEN])
{
    unsigned char full[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    size_t secret_len = strlen(app_secret);

    HMAC(EVP_sm3(), app_secret, (int)secret_len,
         (const unsigned char *)ENC_LABEL, strlen(ENC_LABEL), full, &len);
    memcpy(enc_key, full, SM4_KEY_LEN);

    HMAC(EVP_sm3(), app_secret, (int)secret_len,
         (const unsigned char *)MAC_LABEL, strlen(MAC_LABEL), mac_key, &len);
}

static void to_hex(const unsigned char *data, size_t len, char *out)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < len; ++i) {
        out[i * 2] = digits[data[i] >> 4];
        out[i * 2 + 1] = digits[data[i] & 0x0f];
    }
    out[len * 2] = '\0';
}

/* 校验值覆盖 "iv.Base64 + "." + ciphertext.Base64" 三段拼接 */
static int compute_mac(const unsigned char mac_key[SM3_LEN], const char *iv_b64,
                       const char *ciphertext_b64, char out_hex[MAC_HEX_LEN + 1])
{
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_len = 0;
    HMAC_CTX *ctx = HMAC_CTX_new();
    int ok;

    if (ctx == NULL) {
        return -1;
    }
    ok = HMAC_Init_ex(ctx, mac_key, SM3_LEN, EVP_sm3(), NULL) == 1 &&
         HMAC_Update(ctx, (const unsigned char *)iv_b64, strlen(iv_b64)) == 1 &&
         HMAC_Update(ctx, (const unsigned char *)".", 1) == 1 &&
         HMAC_Update(ctx, (const unsigned char *)ciphertext_b64, strlen(ciphertext_b64)) == 1 &&
         HMAC_Final(ctx, digest, &digest_len) == 1;
    HMAC_CTX_free(ctx);
    if (!ok) {
        return -1;
    }
    to_hex(digest, digest_len, out_hex);
    return 0;
}

static int base64_decode(const char *input, unsigned char *output,
                         size_t output_size, size_t *output_len)
{
    size_t in_len = strlen(input);
    size_t padding = 0;
    int decoded;

    if (in_len == 0 || in_len % 4 != 0 || (in_len / 4) * 3 > output_size) {
        return -1;
    }
    if (input[in_len - 1] == '=') {
        ++padding;
    }
    if (in_len >= 2 && input[in_len - 2] == '=') {
        ++padding;
    }
    decoded = EVP_DecodeBlock(output, (const unsigned char *)input, (int)in_len);
    if (decoded < 0 || (size_t)decoded < padding) {
        return -1;
    }
    *output_len = (size_t)decoded - padding;
    return 0;
}

cipher_result_t decrypt_webhook_payload(const webhook_envelope_t *envelope,
                                        const char *app_secret,
                                        unsigned char *out, size_t out_size,
                                        size_t *out_len)
{
    unsigned char enc_key[SM4_KEY_LEN];
    unsigned char mac_key[SM3_LEN];
    unsigned char iv[64];
    unsigned char ciphertext[BODY_SIZE];
    char expected_hex[MAC_HEX_LEN + 1];
    size_t iv_len = 0;
    size_t ciphertext_len = 0;
    EVP_CIPHER_CTX *ctx;
    int outl = 0;
    int total = 0;

    if (envelope->iv[0] == '\0' || envelope->ciphertext[0] == '\0' || envelope->mac[0] == '\0') {
        return CIPHER_FIELD_MISSING;
    }
    if (strlen(envelope->mac) != MAC_HEX_LEN) {
        return CIPHER_MAC_INVALID;
    }

    derive_keys(app_secret, enc_key, mac_key);
    if (compute_mac(mac_key, envelope->iv, envelope->ciphertext, expected_hex) != 0) {
        return CIPHER_INTERNAL_ERROR;
    }
    /* 先校验完整性再解密，避免对未认证密文执行解密操作 */
    if (CRYPTO_memcmp(envelope->mac, expected_hex, MAC_HEX_LEN) != 0) {
        return CIPHER_MAC_INVALID;
    }

    if (base64_decode(envelope->iv, iv, sizeof(iv), &iv_len) != 0 || iv_len != SM4_IV_LEN) {
        return CIPHER_BASE64_INVALID;
    }
    if (base64_decode(envelope->ciphertext, ciphertext, sizeof(ciphertext), &ciphertext_len) != 0 ||
        ciphertext_len == 0 || ciphertext_len % SM4_KEY_LEN != 0 || ciphertext_len > out_size) {
        return CIPHER_BASE64_INVALID;
    }

    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) {
        return CIPHER_INTERNAL_ERROR;
    }
    if (EVP_DecryptInit_ex(ctx, EVP_sm4_cbc(), NULL, enc_key, iv) != 1 ||
        EVP_DecryptUpdate(ctx, out, &outl, ciphertext, (int)ciphertext_len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return CIPHER_DECRYPT_FAILED;
    }
    total = outl;
    if (EVP_DecryptFinal_ex(ctx, out + total, &outl) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return CIPHER_DECRYPT_FAILED;
    }
    total += outl;
    EVP_CIPHER_CTX_free(ctx);

    out[total] = '\0';
    *out_len = (size_t)total;
    return CIPHER_OK;
}

const char *cipher_error_text(cipher_result_t result)
{
    switch (result) {
    case CIPHER_FIELD_MISSING:
        return "密文报文缺少 iv / ciphertext / mac 字段";
    case CIPHER_MAC_INVALID:
        return "HmacSM3 完整性校验失败，报文被篡改或密钥不匹配";
    case CIPHER_BASE64_INVALID:
        return "iv 或 ciphertext 的 Base64 解码失败";
    case CIPHER_DECRYPT_FAILED:
        return "SM4-CBC 解密或 PKCS7 填充校验失败";
    case CIPHER_INTERNAL_ERROR:
        return "本地加解密初始化失败";
    default:
        return "未知错误";
    }
}
