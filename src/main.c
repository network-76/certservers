#include "certservers/config/config.h"
#include "certservers/config/password_hash.h"

#include <stdio.h>
#include <string.h>

#define CIS_DEFAULT_CONFIG_PATH "/etc/cis/cis.conf"

/* 输出命令行帮助，说明配置文件参数及当前实现状态。 */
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

/* 解析命令行并验证配置；业务服务监听器尚未接入时明确返回未实现状态。 */
int main(int argc, char **argv)
{
    const char *config_path = CIS_DEFAULT_CONFIG_PATH;
    cis_config_t *config = NULL;
    cis_password_hash_config_t password_policy = {0};
    char error_key[64] = {0};
    size_t error_line = 0U;
    int index;
    cis_status_t status;

    if (argc == 2 && strcmp(argv[1], "--self-test") == 0) {
        puts("cis scaffold: implementation pending");
        return 0;
    }
    if (argc == 2 && strcmp(argv[1], "--help") == 0) {
        cis_print_help(argv[0]);
        return 0;
    }
    if (argc == 2 && strcmp(argv[1], "--version") == 0) {
        cis_print_version();
        return 0;
    }

    for (index = 1; index < argc; ++index) {
        if (strcmp(argv[index], "--config") == 0 && index + 1 < argc) {
            config_path = argv[++index];
        } else {
            fprintf(stderr, "invalid command-line argument: %s\n", argv[index]);
            cis_print_help(argv[0]);
            return 2;
        }
    }

    status = cis_config_create(&config);
    if (status != CIS_OK) {
        fputs("unable to allocate configuration state\n", stderr);
        return 1;
    }
    status = cis_config_load_file(config, config_path, &error_line);
    if (status != CIS_OK) {
        if (error_line != 0U) {
            fprintf(stderr, "invalid configuration syntax at line %zu\n", error_line);
        } else {
            fprintf(stderr, "unable to load configuration file: %s\n", config_path);
        }
        cis_config_destroy(config);
        return 1;
    }
    status = cis_password_hash_config_load(
        config, &password_policy, error_key, sizeof(error_key));
    if (status != CIS_OK) {
        fprintf(stderr, "invalid password hash configuration: %s\n", error_key);
        cis_config_destroy(config);
        return 1;
    }

    (void)password_policy;
    fprintf(stderr,
        "configuration validated; CIS request service is not implemented yet\n");
    cis_config_destroy(config);
    return 1;
}
