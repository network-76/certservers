/*
 * 中文接口说明：CIS INI 配置文件基础解析器。
 * 本模块只负责语法解析和键值读取；配置项白名单、类型、范围及跨项约束由上层配置模式校验负责。
 */
#ifndef CERTSERVERS_PLATFORM_CONFIG_CONFIG_H
#define CERTSERVERS_CONFIG_CONFIG_H

#include <stddef.h>

#include "certservers/common/status.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct cis_config cis_config_t;

/* 创建空配置对象；成功时通过 out_config 返回对象。 */
cis_status_t cis_config_create(cis_config_t **out_config);

/* 释放配置对象及其内部资源；允许传入 NULL。 */
void cis_config_destroy(cis_config_t *config);

/*
 * 从文件加载 INI 配置。
 * 支持 [section]、key = value、空行以及行首 #/; 注释。
 * 同一 section 内重复键、格式错误、超长行和资源超限均拒绝。
 * 加载失败时原配置对象保持不变；out_error_line 可选返回错误行号。
 */
cis_status_t cis_config_load_file(
    cis_config_t *config, const char *path, size_t *out_error_line);

/* 读取配置项；返回对象内部字符串，不得由调用方修改或释放。 */
const char *cis_config_get(
    const cis_config_t *config, const char *section, const char *key);

#ifdef __cplusplus
}
#endif

#endif
