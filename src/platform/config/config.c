#include "certservers/platform/config/config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CIS_CONFIG_MAX_ENTRIES 256U
#define CIS_CONFIG_SECTION_MAX 64U
#define CIS_CONFIG_KEY_MAX 64U
#define CIS_CONFIG_VALUE_MAX 512U
#define CIS_CONFIG_LINE_MAX 1024U

typedef struct {
    char section[CIS_CONFIG_SECTION_MAX];
    char key[CIS_CONFIG_KEY_MAX];
    char value[CIS_CONFIG_VALUE_MAX];
} cis_config_entry_t;

struct cis_config {
    size_t count;
    cis_config_entry_t entries[CIS_CONFIG_MAX_ENTRIES];
};

/* 去除字符串首尾空白，并返回首个有效字符位置。 */
static char *cis_config_trim(char *text)
{
    char *end = NULL;

    while (*text == ' ' || *text == '\t' || *text == '\r' || *text == '\n') {
        ++text;
    }
    end = text + strlen(text);
    while (end > text &&
           (end[-1] == ' ' || end[-1] == '\t' ||
            end[-1] == '\r' || end[-1] == '\n')) {
        --end;
    }
    *end = '\0';
    return text;
}

/* 检查字段非空且长度未超过固定存储上限。 */
static int cis_config_copy_field(char *target, size_t capacity, const char *value)
{
    size_t length = strlen(value);

    if (length == 0U || length >= capacity) {
        return 0;
    }
    memcpy(target, value, length + 1U);
    return 1;
}

/* 检查当前 section/key 是否已出现，防止后定义项静默覆盖前定义项。 */
static int cis_config_has_key(
    const cis_config_t *config, size_t count,
    const char *section, const char *key)
{
    size_t index;

    for (index = 0U; index < count; ++index) {
        if (strcmp(config->entries[index].section, section) == 0 &&
            strcmp(config->entries[index].key, key) == 0) {
            return 1;
        }
    }
    return 0;
}

/* 解析一行 INI 文本；返回 1 表示成功或注释/空行，0 表示语法错误。 */
static int cis_config_parse_line(
    cis_config_t *config, char *line, char *section, size_t *out_count)
{
    char *text = cis_config_trim(line);
    char *separator = NULL;
    char *key = NULL;
    char *value = NULL;
    cis_config_entry_t *entry = NULL;

    if (*text == '\0' || *text == '#' || *text == ';') {
        return 1;
    }
    if (*text == '[') {
        char *close = strchr(text + 1, ']');

        if (close == NULL || close[1] != '\0') {
            return 0;
        }
        *close = '\0';
        return cis_config_copy_field(section, CIS_CONFIG_SECTION_MAX,
                                     cis_config_trim(text + 1));
    }
    if (*section == '\0') {
        return 0;
    }

    separator = strchr(text, '=');
    if (separator == NULL) {
        return 0;
    }
    *separator = '\0';
    key = cis_config_trim(text);
    value = cis_config_trim(separator + 1);
    if (!cis_config_copy_field((char[CIS_CONFIG_KEY_MAX]){0},
                               CIS_CONFIG_KEY_MAX, key) ||
        strlen(value) >= CIS_CONFIG_VALUE_MAX ||
        cis_config_has_key(config, *out_count, section, key) ||
        *out_count >= CIS_CONFIG_MAX_ENTRIES) {
        return 0;
    }

    entry = &config->entries[*out_count];
    if (!cis_config_copy_field(entry->section, sizeof(entry->section), section) ||
        !cis_config_copy_field(entry->key, sizeof(entry->key), key)) {
        return 0;
    }
    memcpy(entry->value, value, strlen(value) + 1U);
    ++(*out_count);
    return 1;
}

/* 创建空配置对象。 */
cis_status_t cis_config_create(cis_config_t **out_config)
{
    cis_config_t *config = NULL;

    if (out_config == NULL) {
        return CIS_ERR_INVALID_ARGUMENT;
    }
    *out_config = NULL;
    config = calloc(1U, sizeof(*config));
    if (config == NULL) {
        return CIS_ERR_RESOURCE_EXHAUSTED;
    }
    *out_config = config;
    return CIS_OK;
}

/* 释放配置对象及其内部资源。 */
void cis_config_destroy(cis_config_t *config)
{
    if (config != NULL) {
        memset(config, 0, sizeof(*config));
        free(config);
    }
}

/* 加载文件到临时对象，完整成功后再替换原对象，避免部分配置生效。 */
cis_status_t cis_config_load_file(
    cis_config_t *config, const char *path, size_t *out_error_line)
{
    FILE *file = NULL;
    cis_config_t *temporary = NULL;
    char line[CIS_CONFIG_LINE_MAX];
    char section[CIS_CONFIG_SECTION_MAX] = {0};
    size_t line_number = 0U;
    size_t count = 0U;
    cis_status_t status = CIS_OK;

    if (out_error_line != NULL) {
        *out_error_line = 0U;
    }
    if (config == NULL || path == NULL || *path == '\0') {
        return CIS_ERR_INVALID_ARGUMENT;
    }
    file = fopen(path, "r");
    if (file == NULL) {
        return CIS_ERR_NOT_FOUND;
    }
    status = cis_config_create(&temporary);
    if (status != CIS_OK) {
        fclose(file);
        return status;
    }

    while (fgets(line, sizeof(line), file) != NULL) {
        size_t length;
        ++line_number;
        length = strlen(line);
        if (length == sizeof(line) - 1U && line[length - 1U] != '\n' &&
            !feof(file)) {
            status = CIS_ERR_INVALID_ARGUMENT;
            break;
        }
        if (!cis_config_parse_line(temporary, line, section, &count)) {
            status = CIS_ERR_INVALID_ARGUMENT;
            break;
        }
    }
    if (ferror(file)) {
        status = CIS_ERR_INTERNAL;
    }
    if (fclose(file) != 0 && status == CIS_OK) {
        status = CIS_ERR_INTERNAL;
    }

    if (status == CIS_OK) {
        temporary->count = count;
        memcpy(config, temporary, sizeof(*config));
    } else if (out_error_line != NULL) {
        *out_error_line = line_number;
    }
    cis_config_destroy(temporary);
    return status;
}

/* 返回配置项只读值；不存在时返回 NULL。 */
const char *cis_config_get(
    const cis_config_t *config, const char *section, const char *key)
{
    size_t index;

    if (config == NULL || section == NULL || key == NULL) {
        return NULL;
    }
    for (index = 0U; index < config->count; ++index) {
        if (strcmp(config->entries[index].section, section) == 0 &&
            strcmp(config->entries[index].key, key) == 0) {
            return config->entries[index].value;
        }
    }
    return NULL;
}
