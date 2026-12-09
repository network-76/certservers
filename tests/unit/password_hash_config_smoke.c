#include "certservers/modules/identity/password_hash_config.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* 将测试配置写入临时文件，返回是否完整写入。 */
static int write_password_config(const char *path, const char *algorithm,
                                 const char *argon_iterations)
{
    FILE *file = fopen(path, "w");

    if (file == NULL) {
        return 0;
    }
    if (fprintf(file,
        "[password_hash]\n"
        "algorithm = %s\n"
        "argon2id_memory_kib = 19456\n"
        "argon2id_iterations = %s\n"
        "argon2id_parallelism = 1\n"
        "argon2id_salt_length = 16\n"
        "argon2id_hash_length = 32\n"
        "pbkdf2_sm3_iterations = 600000\n"
        "pbkdf2_sm3_salt_length = 16\n"
        "pbkdf2_sm3_hash_length = 32\n",
        algorithm, argon_iterations) < 0) {
        fclose(file);
        return 0;
    }
    return fclose(file) == 0;
}

/* 验证默认算法、可选算法和非法参数均按策略处理。 */
int main(void)
{
    char path[128];
    char error_key[64];
    cis_config_t *config = NULL;
    cis_password_hash_config_t policy = {0};

    if (snprintf(path, sizeof(path), "/tmp/cis-password-config-%ld.ini",
                 (long)getpid()) < 0 ||
        cis_config_create(&config) != CIS_OK) {
        return 1;
    }
    if (!write_password_config(path, "argon2id", "2") ||
        cis_config_load_file(config, path, NULL) != CIS_OK ||
        cis_password_hash_config_load(config, &policy, error_key,
                                       sizeof(error_key)) != CIS_OK ||
        policy.algorithm != CIS_PASSWORD_HASH_ARGON2ID ||
        policy.argon2id_memory_kib != 19456U) {
        fputs("valid Argon2id password configuration was rejected\n", stderr);
        goto failure;
    }
    if (!write_password_config(path, "pbkdf2-hmac-sm3", "2") ||
        cis_config_load_file(config, path, NULL) != CIS_OK ||
        cis_password_hash_config_load(config, &policy, error_key,
                                       sizeof(error_key)) != CIS_OK ||
        policy.algorithm != CIS_PASSWORD_HASH_PBKDF2_HMAC_SM3) {
        fputs("valid PBKDF2-HMAC-SM3 selection was rejected\n", stderr);
        goto failure;
    }
    if (!write_password_config(path, "argon2id", "0") ||
        cis_config_load_file(config, path, NULL) != CIS_OK ||
        cis_password_hash_config_load(config, &policy, error_key,
                                       sizeof(error_key)) != CIS_ERR_INVALID_ARGUMENT ||
        strcmp(error_key, "argon2id_iterations") != 0) {
        fputs("invalid Argon2id iteration count was not rejected\n", stderr);
        goto failure;
    }

    cis_config_destroy(config);
    unlink(path);
    puts("password hash configuration smoke: OK");
    return 0;

failure:
    cis_config_destroy(config);
    unlink(path);
    return 1;
}
