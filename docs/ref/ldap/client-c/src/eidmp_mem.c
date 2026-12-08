/**
 * @file eidmp_mem.c
 * @brief EIDMP C 语言客户端内存管理、错误码映射与安全工具
 * @note 单文件行数约束：不超过 700 行
 */

#include "eidmp_internal.h"
#include <stdlib.h>
#include <string.h>

/**
 * @brief 错误码中文字符串映射表
 */
const char* eidmp_strerror(eidmp_error_t err) {
    switch (err) {
        case EIDMP_OK:
            return "操作成功完成";
        case EIDMP_ERR_INVALID_PARAM:
            return "输入参数非法或关键指针为空";
        case EIDMP_ERR_NOMEM:
            return "内存分配失败";
        case EIDMP_ERR_CONNECT_FAILED:
            return "建立网络连接失败或超时";
        case EIDMP_ERR_TLS_FAILED:
            return "TLS 加密通道协商或证书校验失败";
        case EIDMP_ERR_BIND_FAILED:
            return "服务账号 Bind 鉴权失败或密码错误";
        case EIDMP_ERR_SEARCH_FAILED:
            return "目录检索请求失败";
        case EIDMP_ERR_NOT_FOUND:
            return "未检索到匹配的目标条目";
        case EIDMP_ERR_TIMEOUT:
            return "操作超时";
        case EIDMP_ERR_SERVER_DOWN:
            return "LDAP 服务端不可达或连接中断";
        case EIDMP_ERR_INTERNAL:
        default:
            return "内部未知系统错误";
    }
}

/**
 * @brief 将原生 OpenLDAP 返回码映射为平台统一错误码
 */
int eidmp_map_ldap_error(int ldap_err) {
    switch (ldap_err) {
        case LDAP_SUCCESS:
            return EIDMP_OK;
        case LDAP_PARAM_ERROR:
            return EIDMP_ERR_INVALID_PARAM;
        case LDAP_NO_MEMORY:
            return EIDMP_ERR_NOMEM;
        case LDAP_SERVER_DOWN:
        case LDAP_CONNECT_ERROR:
            return EIDMP_ERR_CONNECT_FAILED;
        case LDAP_INVALID_CREDENTIALS:
        case LDAP_INSUFFICIENT_ACCESS:
            return EIDMP_ERR_BIND_FAILED;
        case LDAP_NO_SUCH_OBJECT:
            return EIDMP_ERR_NOT_FOUND;
        case LDAP_TIMEOUT:
            return EIDMP_ERR_TIMEOUT;
        default:
            return EIDMP_ERR_SEARCH_FAILED;
    }
}

/**
 * @brief 安全的字符串拷贝
 */
char* eidmp_strdup(const char *src) {
    if (!src) {
        return NULL;
    }
    size_t len = strlen(src);
    char *dest = (char*)malloc(len + 1);
    if (!dest) {
        return NULL;
    }
    memcpy(dest, src, len);
    dest[len] = '\0';
    return dest;
}

/**
 * @brief 敏感内存安全清零 (防编译器 Dead Store 优化)
 */
void eidmp_memzero(void *ptr, size_t len) {
    if (!ptr || len == 0) {
        return;
    }
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

/**
 * @brief 释放单用户条目内存
 */
void eidmp_ldap_free_user(eidmp_user_entry_t *user) {
    if (!user) {
        return;
    }

    if (user->user_id) {
        free(user->user_id);
        user->user_id = NULL;
    }
    if (user->uid) {
        free(user->uid);
        user->uid = NULL;
    }
    if (user->cn) {
        free(user->cn);
        user->cn = NULL;
    }
    if (user->gender) {
        free(user->gender);
        user->gender = NULL;
    }
    if (user->mail) {
        free(user->mail);
        user->mail = NULL;
    }
    if (user->telephone) {
        free(user->telephone);
        user->telephone = NULL;
    }
    if (user->department_number) {
        free(user->department_number);
        user->department_number = NULL;
    }
    if (user->department_name) {
        free(user->department_name);
        user->department_name = NULL;
    }
    if (user->employee_type) {
        free(user->employee_type);
        user->employee_type = NULL;
    }

    // 释放用户组 DN 列表
    if (user->groups) {
        for (size_t i = 0; i < user->group_count; i++) {
            if (user->groups[i]) {
                free(user->groups[i]);
                user->groups[i] = NULL;
            }
        }
        free(user->groups);
        user->groups = NULL;
    }

    free(user);
}

/**
 * @brief 从 Base DN 提取根 DN（不区分大小写识别 ou= 首段并跳过首个未转义逗号）
 */
const char* eidmp_extract_root_dn(const char *base_dn) {
    if (!base_dn) {
        return NULL;
    }

    const char *p = base_dn;
    while (*p == ' ' || *p == '\t') {
        p++;
    }

    if (strncasecmp(p, "ou=", 3) == 0) {
        const char *q = p + 3;
        while (*q != '\0') {
            if (*q == '\\' && q[1] != '\0') {
                q += 2;
                continue;
            }
            if (*q == ',') {
                q++;
                while (*q == ' ' || *q == '\t') {
                    q++;
                }
                return (*q != '\0') ? q : base_dn;
            }
            q++;
        }
    }

    return base_dn;
}

/**
 * @brief 释放单个受控设备条目内存
 */
void eidmp_ldap_free_device(eidmp_device_entry_t *device) {
    if (!device) {
        return;
    }

    if (device->device_uuid) {
        free(device->device_uuid);
        device->device_uuid = NULL;
    }
    if (device->device_name) {
        free(device->device_name);
        device->device_name = NULL;
    }
    if (device->device_type) {
        free(device->device_type);
        device->device_type = NULL;
    }
    if (device->category_path) {
        free(device->category_path);
        device->category_path = NULL;
    }
    if (device->device_os) {
        free(device->device_os);
        device->device_os = NULL;
    }
    if (device->manufacturer) {
        free(device->manufacturer);
        device->manufacturer = NULL;
    }
    if (device->product_model) {
        free(device->product_model);
        device->product_model = NULL;
    }
    if (device->serial_number) {
        free(device->serial_number);
        device->serial_number = NULL;
    }
    if (device->mac_address) {
        free(device->mac_address);
        device->mac_address = NULL;
    }
    if (device->auxiliary_macs) {
        for (size_t i = 0; i < device->auxiliary_mac_count; i++) {
            if (device->auxiliary_macs[i]) {
                free(device->auxiliary_macs[i]);
                device->auxiliary_macs[i] = NULL;
            }
        }
        free(device->auxiliary_macs);
        device->auxiliary_macs = NULL;
    }
    device->auxiliary_mac_count = 0;
    if (device->owner_user_id) {
        free(device->owner_user_id);
        device->owner_user_id = NULL;
    }
    if (device->ownership_type) {
        free(device->ownership_type);
        device->ownership_type = NULL;
    }
    if (device->dept_id) {
        free(device->dept_id);
        device->dept_id = NULL;
    }
    if (device->device_status) {
        free(device->device_status);
        device->device_status = NULL;
    }

    // 释放所属设备组列表
    if (device->groups) {
        for (size_t i = 0; i < device->group_count; i++) {
            if (device->groups[i]) {
                free(device->groups[i]);
                device->groups[i] = NULL;
            }
        }
        free(device->groups);
        device->groups = NULL;
    }
    device->group_count = 0;

    free(device);
}

/**
 * @brief 释放单个受控设备组条目内存
 */
void eidmp_ldap_free_device_group(eidmp_device_group_entry_t *group) {
    if (!group) {
        return;
    }

    if (group->group_code) {
        free(group->group_code);
        group->group_code = NULL;
    }
    if (group->description) {
        free(group->description);
        group->description = NULL;
    }

    // 释放成员设备 UUID 列表
    if (group->member_uuids) {
        for (size_t i = 0; i < group->member_count; i++) {
            if (group->member_uuids[i]) {
                free(group->member_uuids[i]);
                group->member_uuids[i] = NULL;
            }
        }
        free(group->member_uuids);
        group->member_uuids = NULL;
    }
    group->member_count = 0;

    free(group);
}

