#include "certservers/config/config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* 将指定文本写入本次测试独占的临时文件。 */
static int write_config(const char *path, const char *content)
{
    FILE *file = fopen(path, "w");

    if (file == NULL) {
        return 0;
    }
    if (fputs(content, file) == EOF) {
        fclose(file);
        return 0;
    }
    return fclose(file) == 0;
}

/* 验证有效配置、空白处理、重复键拒绝及失败时保留旧配置。 */
int main(void)
{
    char path[128];
    size_t error_line = 0U;
    cis_config_t *config = NULL;
    const char *value = NULL;
    const char *valid =
        "# comment\n"
        "[server]\n"
        "name = cis\n"
        "socket_path=/run/cis.sock\n"
        "\n"
        "[password_hash]\n"
        "algorithm = argon2id\n";
    const char *duplicate =
        "[server]\n"
        "name = first\n"
        "name = second\n";

    if (snprintf(path, sizeof(path), "/tmp/cis-config-test-%ld.ini",
                 (long)getpid()) < 0) {
        return 1;
    }
    if (cis_config_create(&config) != CIS_OK || config == NULL) {
        fputs("config object creation failed\n", stderr);
        return 1;
    }
    if (!write_config(path, valid) ||
        cis_config_load_file(config, path, &error_line) != CIS_OK) {
        fputs("valid INI configuration was rejected\n", stderr);
        cis_config_destroy(config);
        unlink(path);
        return 1;
    }
    value = cis_config_get(config, "server", "name");
    if (value == NULL || strcmp(value, "cis") != 0 ||
        cis_config_get(config, "password_hash", "algorithm") == NULL ||
        cis_config_get(config, "missing", "key") != NULL) {
        fputs("configuration lookup returned an unexpected value\n", stderr);
        cis_config_destroy(config);
        unlink(path);
        return 1;
    }
    if (!write_config(path, duplicate) ||
        cis_config_load_file(config, path, &error_line) != CIS_ERR_INVALID_ARGUMENT ||
        error_line != 3U) {
        fputs("duplicate configuration key was not rejected\n", stderr);
        cis_config_destroy(config);
        unlink(path);
        return 1;
    }
    value = cis_config_get(config, "server", "name");
    if (value == NULL || strcmp(value, "cis") != 0) {
        fputs("failed reload modified the active configuration\n", stderr);
        cis_config_destroy(config);
        unlink(path);
        return 1;
    }

    cis_config_destroy(config);
    unlink(path);
    puts("configuration parser smoke: OK");
    return 0;
}
