/**
 * @file main.c
 * @brief EIDMP C 语言轻量独立诊断与测试 CLI 工具 (eidmp-ldap-client)
 * @note 单文件行数约束：不超过 700 行
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif

#include "eidmp_ldap.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static void print_usage(const char *prog) {
    printf("EIDMP 轻量 LDAP 客户端调试工具\n\n");
    printf("用法: %s [选项]\n\n", prog);
    printf("选项说明:\n");
    printf("  -h, --host <IP/域名>     LDAP 服务端主机 (默认: 127.0.0.1)\n");
    printf("  -p, --port <端口>        服务端口 (默认: 389)\n");
    printf("  -m, --mode <模式>        加密传输模式: none | starttls | ldaps (默认: starttls)\n");
    printf("  -k, --insecure           跳过 CA 证书验证 (仅现场排障，生产设备禁用)\n");
    printf("  -c, --ca <路径>          CA 根证书 PEM 文件路径 (严格校验下必填)\n");
    printf("  -D, --bind-dn <DN>       服务账号 Bind DN\n");
    printf("  -w, --bind-pw <密码>     服务账号密码\n");
    printf("  -b, --base-dn <DN>       查询 Base DN (未显式指定时按操作自动选用对应默认 OU)\n");
    printf("  -u, --uid <账号>         精确查询指定 UID 用户准入信息\n");
    printf("  --user-id <USER_ID>      按平台主键 eidmpUserID 精确反查用户信息\n");
    printf("  --ping                   发起 Root DSE 心跳健康探测\n");
    printf("  --paged                  发起全量用户分页拉取测试\n");
    printf("  --mac, --device-mac <MAC> 按固定/辅助 MAC 精确查询受控设备准入信息\n");
    printf("  --device-uuid <UUID>     按设备 UUID 精确查询受控设备准入信息\n");
    printf("  --devices-paged          发起全量受控设备分页拉取测试\n");
    printf("  --device-groups-paged    发起全量受控设备组分页拉取测试 (自动过滤占位 DN)\n");
    printf("  --help                   显示本帮助信息\n");
}

/* 打印单用户详情 */
static void print_user_detail(const eidmp_user_entry_t *user) {
    printf("\n----- 用户信息详情 -----\n");
    printf("用户主键:   %s\n", user->user_id ? user->user_id : "未发布/未同步");
    printf("登录账号:   %s\n", user->uid ? user->uid : "");
    printf("用户姓名:   %s\n", user->cn ? user->cn : "");
    printf("用户性别:   %s\n", user->gender ? user->gender : "未填写");
    printf("电子邮箱:   %s\n", user->mail ? user->mail : "");
    printf("联系电话:   %s\n", user->telephone ? user->telephone : "");
    printf("所属部门:   %s (编码: %s)\n",
           user->department_name ? user->department_name : "无",
           user->department_number ? user->department_number : "无");
    const char *status_str = "正常 (放行)";
    if (user->is_locked) {
        if (user->employee_type && strcmp(user->employee_type, "PENDING_ACTIVE") == 0) {
            status_str = "待激活保护 (拒绝准入)";
        } else {
            status_str = "已锁定/停用 (拒绝准入)";
        }
    }
    printf("账号状态:   %s (业务状态: %s)\n", status_str, user->employee_type ? user->employee_type : "未知");
    printf("所属用户组: 共 %zu 个\n", user->group_count);
    for (size_t g = 0; g < user->group_count; g++) {
        printf("  [%zu] %s\n", g + 1, user->groups[g]);
    }
    printf("------------------------\n");
}

/* 用户分页遍历回调函数 */
static int on_user_entry(const eidmp_user_entry_t *user, void *userdata) {
    int *count = (int *)userdata;
    (*count)++;
    printf("[%3d] UserID: %-36s UID: %-15s 姓名: %-8s 性别: %-4s 邮箱: %-25s 部门: %s (冻结: %s)\n",
           *count,
           user->user_id ? user->user_id : "-",
           user->uid ? user->uid : "-",
           user->cn ? user->cn : "-",
           user->gender ? user->gender : "-",
           user->mail ? user->mail : "-",
           user->department_name ? user->department_name : "-",
           user->is_locked ? "是" : "否");
    return 0;
}

/* 打印单台受控设备详情 */
static void print_device_detail(const eidmp_device_entry_t *dev) {
    printf("\n----- 受控设备信息详情 -----\n");
    printf("设备 UUID:  %s\n", dev->device_uuid ? dev->device_uuid : "");
    printf("设备名称:   %s\n", dev->device_name ? dev->device_name : "");
    printf("设备类型:   %s (路径: %s)\n",
           dev->device_type ? dev->device_type : "无",
           dev->category_path ? dev->category_path : "无");
    printf("操作系统:   %s\n", dev->device_os ? dev->device_os : "未填写");
    printf("厂商/型号:  %s / %s\n",
           dev->manufacturer ? dev->manufacturer : "无",
           dev->product_model ? dev->product_model : "无");
    printf("硬件序列号: %s\n", dev->serial_number ? dev->serial_number : "无");
    printf("固定 MAC:   %s\n", dev->mac_address ? dev->mac_address : "无");
    printf("辅助 MAC:   共 %zu 个\n", dev->auxiliary_mac_count);
    for (size_t m = 0; m < dev->auxiliary_mac_count; m++) {
        printf("  [%zu] %s\n", m + 1, dev->auxiliary_macs[m]);
    }
    printf("使用人 ID:  %s (所有权: %s, 部门 ID: %s)\n",
           dev->owner_user_id ? dev->owner_user_id : "无",
           dev->ownership_type ? dev->ownership_type : "未知",
           dev->dept_id ? dev->dept_id : "0");
    printf("准入状态:   %s (设备状态: %s)\n",
           dev->is_active ? "正常 (放行)" : "停用/报废/异常 (拒绝准入)",
           dev->device_status ? dev->device_status : "未知");
    printf("所属设备组: 共 %zu 个\n", dev->group_count);
    for (size_t g = 0; g < dev->group_count; g++) {
        printf("  [%zu] %s\n", g + 1, dev->groups[g]);
    }
    printf("----------------------------\n");
}

/* 受控设备分页遍历回调函数 */
static int on_device_entry(const eidmp_device_entry_t *dev, void *userdata) {
    int *count = (int *)userdata;
    (*count)++;
    printf("[%3d] UUID: %-16s 名称: %-16s 固定MAC: %-17s 辅助MAC: %zu 类型: %-14s 状态: %-8s (准入: %s, 设备组: %zu)\n",
           *count,
           dev->device_uuid ? dev->device_uuid : "-",
           dev->device_name ? dev->device_name : "-",
           dev->mac_address ? dev->mac_address : "-",
           dev->auxiliary_mac_count,
           dev->device_type ? dev->device_type : "-",
           dev->device_status ? dev->device_status : "-",
           dev->is_active ? "放行" : "拒绝",
           dev->group_count);
    return 0;
}

/* 受控设备组分页遍历回调函数 */
static int on_device_group_entry(const eidmp_device_group_entry_t *group, void *userdata) {
    int *count = (int *)userdata;
    (*count)++;
    printf("[%3d] 组编码: %-16s 描述: %-20s 有效成员数: %zu",
           *count,
           group->group_code ? group->group_code : "-",
           group->description ? group->description : "-",
           group->member_count);
    if (group->member_count > 0 && group->member_uuids) {
        printf(" [成员: ");
        for (size_t i = 0; i < group->member_count; i++) {
            printf("%s%s", (i > 0) ? ", " : "", group->member_uuids[i]);
        }
        printf("]");
    }
    printf("\n");
    return 0;
}

int main(int argc, char *argv[]) {
    eidmp_ldap_config_t config;
    memset(&config, 0, sizeof(config));

    // 默认配置
    snprintf(config.host, sizeof(config.host), "%s", "127.0.0.1");
    config.port = 389;
    config.enc_mode = EIDMP_ENC_STARTTLS;
    config.timeout_seconds = 5;
    config.insecure_skip_verify = false;

    char base_dn[256] = "ou=Users,dc=eidmp,dc=com";
    bool base_dn_set = false;
    char query_uid[128] = "";
    char query_user_id[128] = "";
    char query_mac[64] = "";
    char query_device_uuid[128] = "";
    bool do_ping = false;
    bool do_paged = false;
    bool do_devices_paged = false;
    bool do_device_groups_paged = false;

    // 解析命令行参数
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--host") == 0) {
            if (++i < argc) snprintf(config.host, sizeof(config.host), "%s", argv[i]);
        } else if (strcmp(argv[i], "-p") == 0 || strcmp(argv[i], "--port") == 0) {
            if (++i < argc) config.port = atoi(argv[i]);
        } else if (strcmp(argv[i], "-m") == 0 || strcmp(argv[i], "--mode") == 0) {
            if (++i < argc) {
                if (strcasecmp(argv[i], "none") == 0) config.enc_mode = EIDMP_ENC_NONE;
                else if (strcasecmp(argv[i], "ldaps") == 0) config.enc_mode = EIDMP_ENC_LDAPS;
                else config.enc_mode = EIDMP_ENC_STARTTLS;
            }
        } else if (strcmp(argv[i], "-k") == 0 || strcmp(argv[i], "--insecure") == 0) {
            config.insecure_skip_verify = true;
        } else if (strcmp(argv[i], "-c") == 0 || strcmp(argv[i], "--ca") == 0) {
            if (++i < argc) snprintf(config.ca_cert_path, sizeof(config.ca_cert_path), "%s", argv[i]);
        } else if (strcmp(argv[i], "-D") == 0 || strcmp(argv[i], "--bind-dn") == 0) {
            if (++i < argc) snprintf(config.bind_dn, sizeof(config.bind_dn), "%s", argv[i]);
        } else if (strcmp(argv[i], "-w") == 0 || strcmp(argv[i], "--bind-pw") == 0) {
            if (++i < argc) snprintf(config.bind_password, sizeof(config.bind_password), "%s", argv[i]);
        } else if (strcmp(argv[i], "-b") == 0 || strcmp(argv[i], "--base-dn") == 0) {
            if (++i < argc) {
                snprintf(base_dn, sizeof(base_dn), "%s", argv[i]);
                base_dn_set = true;
            }
        } else if (strcmp(argv[i], "-u") == 0 || strcmp(argv[i], "--uid") == 0) {
            if (++i < argc) snprintf(query_uid, sizeof(query_uid), "%s", argv[i]);
        } else if (strcmp(argv[i], "--user-id") == 0) {
            if (++i < argc) snprintf(query_user_id, sizeof(query_user_id), "%s", argv[i]);
        } else if (strcmp(argv[i], "--mac") == 0 || strcmp(argv[i], "--device-mac") == 0) {
            if (++i < argc) snprintf(query_mac, sizeof(query_mac), "%s", argv[i]);
        } else if (strcmp(argv[i], "--device-uuid") == 0) {
            if (++i < argc) snprintf(query_device_uuid, sizeof(query_device_uuid), "%s", argv[i]);
        } else if (strcmp(argv[i], "--ping") == 0) {
            do_ping = true;
        } else if (strcmp(argv[i], "--paged") == 0) {
            do_paged = true;
        } else if (strcmp(argv[i], "--devices-paged") == 0) {
            do_devices_paged = true;
        } else if (strcmp(argv[i], "--device-groups-paged") == 0) {
            do_device_groups_paged = true;
        } else if (strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        }
    }

    printf("=========================================\n");
    printf("   EIDMP C 语言 LDAP 设备端客户端测试工具  \n");
    printf("=========================================\n");
    printf("目标主机: %s:%d\n", config.host, config.port);
    printf("加密模式: %s\n", (config.enc_mode == EIDMP_ENC_NONE) ? "明文 (None)" :
                          (config.enc_mode == EIDMP_ENC_LDAPS) ? "LDAPS (端口原生TLS)" : "StartTLS (端口升级TLS)");
    printf("证书校验: %s\n", config.insecure_skip_verify ? "跳过校验 (允许自签名)" : "严格证书校验");

    // 1. 初始化客户端句柄与底层网络连接
    eidmp_ldap_ctx_t *ctx = NULL;
    int rc = eidmp_ldap_init(&ctx, &config);
    if (rc != EIDMP_OK) {
        fprintf(stderr, "\n[错误] 连接建立失败: %s (代码: %d)\n", eidmp_strerror(rc), rc);
        if (rc == EIDMP_ERR_TLS_FAILED && !config.insecure_skip_verify) {
            fprintf(stderr, "[提示] 严格校验必须通过 -c 指定平台 CA 根证书；-k 仅用于测试\n");
        }
        return 1;
    }
    printf("[成功] 底层连接与 TLS 协商完成\n");

    // 2. 若指定了 --ping 命令，测试心跳探活
    if (do_ping) {
        printf("\n正在发起 Root DSE 心跳探活测试...\n");
        rc = eidmp_ldap_ping(ctx);
        if (rc == EIDMP_OK) {
            printf("[成功] 心跳探测正常，LDAP 服务端状态健康\n");
        } else {
            fprintf(stderr, "[错误] 心跳探测失败: %s (代码: %d)\n", eidmp_strerror(rc), rc);
        }
        eidmp_ldap_destroy(ctx);
        return (rc == EIDMP_OK) ? 0 : 1;
    }

    // 3. 服务账号认证绑定
    if (strlen(config.bind_dn) > 0) {
        printf("正在绑定服务账号: %s ...\n", config.bind_dn);
        rc = eidmp_ldap_bind(ctx);
        if (rc != EIDMP_OK) {
            fprintf(stderr, "\n[错误] 服务账号 Bind 失败: %s (代码: %d)\n", eidmp_strerror(rc), rc);
            eidmp_ldap_destroy(ctx);
            return 1;
        }
        printf("[成功] 服务账号 Bind 鉴权成功\n");
    }

    const char *user_base_dn = base_dn_set ? base_dn : "ou=Users,dc=eidmp,dc=com";
    const char *device_base_dn = base_dn_set ? base_dn : "ou=Devices,dc=eidmp,dc=com";
    const char *group_base_dn = base_dn_set ? base_dn : "ou=DeviceGroups,dc=eidmp,dc=com";

    // 4. 精确查询单用户信息（按 uid）
    if (strlen(query_uid) > 0) {
        printf("\n正在检索用户 [%s] (BaseDN: %s) ...\n", query_uid, user_base_dn);
        eidmp_user_entry_t *user = NULL;
        rc = eidmp_ldap_get_user_by_uid(ctx, user_base_dn, query_uid, &user);

        if (rc == EIDMP_OK && user) {
            print_user_detail(user);
            eidmp_ldap_free_user(user);
        } else {
            fprintf(stderr, "\n[结果] 未检索到用户: %s (代码: %d)\n", eidmp_strerror(rc), rc);
        }
    }

    // 4.1 按平台主键 eidmpUserID 精准反查单用户信息
    if (strlen(query_user_id) > 0) {
        printf("\n正在按平台主键 eidmpUserID 检索用户 [%s] (BaseDN: %s) ...\n", query_user_id, user_base_dn);
        eidmp_user_entry_t *user = NULL;
        rc = eidmp_ldap_get_user_by_id(ctx, user_base_dn, query_user_id, &user);

        if (rc == EIDMP_OK && user) {
            print_user_detail(user);
            eidmp_ldap_free_user(user);
        } else {
            fprintf(stderr, "\n[结果] 未检索到用户: %s (代码: %d)\n", eidmp_strerror(rc), rc);
        }
    }

    // 5. 用户分页遍历测试
    if (do_paged) {
        printf("\n正在执行全量用户分页拉取 (BaseDN: %s) ...\n", user_base_dn);
        int total_count = 0;
        rc = eidmp_ldap_search_paged(ctx, user_base_dn, NULL, 50, on_user_entry, &total_count);
        if (rc == EIDMP_OK) {
            printf("\n[成功] 分页遍历完成，共检索到 %d 个用户条目\n", total_count);
        } else {
            fprintf(stderr, "\n[错误] 分页检索异常: %s (代码: %d)\n", eidmp_strerror(rc), rc);
        }
    }

    // 6. 按 MAC 精准查询受控设备
    if (strlen(query_mac) > 0) {
        printf("\n正在按 MAC 检索受控设备 [%s] (BaseDN: %s) ...\n", query_mac, device_base_dn);
        eidmp_device_entry_t *dev = NULL;
        rc = eidmp_ldap_get_device_by_mac(ctx, device_base_dn, query_mac, &dev);
        if (rc == EIDMP_OK && dev) {
            print_device_detail(dev);
            eidmp_ldap_free_device(dev);
        } else {
            fprintf(stderr, "\n[结果] 未检索到受控设备: %s (代码: %d)\n", eidmp_strerror(rc), rc);
        }
    }

    // 7. 按 UUID 精准查询受控设备
    if (strlen(query_device_uuid) > 0) {
        printf("\n正在按 UUID 检索受控设备 [%s] (BaseDN: %s) ...\n", query_device_uuid, device_base_dn);
        eidmp_device_entry_t *dev = NULL;
        rc = eidmp_ldap_get_device_by_uuid(ctx, device_base_dn, query_device_uuid, &dev);
        if (rc == EIDMP_OK && dev) {
            print_device_detail(dev);
            eidmp_ldap_free_device(dev);
        } else {
            fprintf(stderr, "\n[结果] 未检索到受控设备: %s (代码: %d)\n", eidmp_strerror(rc), rc);
        }
    }

    // 8. 受控设备全量分页遍历
    if (do_devices_paged) {
        printf("\n正在执行全量受控设备分页拉取 (BaseDN: %s) ...\n", device_base_dn);
        int total_count = 0;
        rc = eidmp_ldap_search_devices_paged(ctx, device_base_dn, NULL, 50, on_device_entry, &total_count);
        if (rc == EIDMP_OK) {
            printf("\n[成功] 受控设备分页遍历完成，共检索到 %d 台受控设备\n", total_count);
        } else {
            fprintf(stderr, "\n[错误] 受控设备分页检索异常: %s (代码: %d)\n", eidmp_strerror(rc), rc);
        }
    }

    // 9. 受控设备组全量分页遍历（自动过滤空组占位 DN）
    if (do_device_groups_paged) {
        printf("\n正在执行全量受控设备组分页拉取 (BaseDN: %s) ...\n", group_base_dn);
        int total_count = 0;
        rc = eidmp_ldap_search_device_groups_paged(ctx, group_base_dn, NULL, 50, on_device_group_entry, &total_count);
        if (rc == EIDMP_OK) {
            printf("\n[成功] 受控设备组分页遍历完成，共检索到 %d 个设备组\n", total_count);
        } else {
            fprintf(stderr, "\n[错误] 受控设备组分页检索异常: %s (代码: %d)\n", eidmp_strerror(rc), rc);
        }
    }

    // 10. 关闭连接并释放资源
    eidmp_ldap_destroy(ctx);
    printf("\n会话已安全释放。\n");
    return 0;
}
