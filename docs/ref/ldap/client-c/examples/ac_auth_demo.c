/**
 * @file ac_auth_demo.c
 * @brief 嵌入式网络控制器 (AC) 内嵌集成准入鉴权范例程序（含用户与受控设备校验）
 * @note 单文件行数约束：不超过 700 行
 */

#include "eidmp_ldap.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/**
 * @brief 模拟 AC 终端设备准入核验（支持 MAC 与设备 UUID）
 * @note 面向移动端开启随机 MAC 场景，建议通过 EAP-TLS 客户端证书 CN/SAN 提取 device_uuid，
 *       优先走 eidmp_ldap_get_device_by_uuid()；固定物理 MAC 哑终端则走 eidmp_ldap_get_device_by_mac()。
 * @param[in] ctx 已完成 Bind 认证的 LDAP 会话上下文
 * @param[in] mac_or_uuid 终端 MAC 地址（如 AA-BB-CC-DD-EE-FF）或设备 UUID（如 DEV-0001）
 * @return 0 放行准入；-1 拒绝准入
 */
int ac_simulate_device_check(eidmp_ldap_ctx_t *ctx, const char *mac_or_uuid) {
    if (!ctx || !mac_or_uuid || mac_or_uuid[0] == '\0') {
        return -1;
    }

    const char *device_base_dn = "ou=Devices,dc=eidmp,dc=com";
    eidmp_device_entry_t *device = NULL;

    // 优先按 MAC 尝试（内部严格校验 12 位十六进制），格式不符时按设备 UUID 查询
    int rc = eidmp_ldap_get_device_by_mac(ctx, device_base_dn, mac_or_uuid, &device);
    if (rc == EIDMP_ERR_INVALID_PARAM) {
        rc = eidmp_ldap_get_device_by_uuid(ctx, device_base_dn, mac_or_uuid, &device);
    }

    if (rc != EIDMP_OK || device == NULL) {
        printf("[AC 设备策略] 未检索到受控设备 [%s] (错误码: %d)，拒绝设备级准入。\n", mac_or_uuid, rc);
        return -1;
    }

    int access_granted = -1;
    if (!device->is_active) {
        printf("[AC 设备策略] 设备 [%s] (%s) 当前状态为 %s，禁止接入企业网络！\n",
               device->device_uuid ? device->device_uuid : mac_or_uuid,
               device->device_name ? device->device_name : "未命名",
               device->device_status ? device->device_status : "UNKNOWN");
        access_granted = -1;
    } else {
        printf("[AC 设备策略] 设备 [%s] (%s, 固定MAC: %s, 辅助MAC数: %zu, 类型: %s) 状态 ACTIVE，所属设备组: %zu 个，放行准入。\n",
               device->device_uuid ? device->device_uuid : mac_or_uuid,
               device->device_name ? device->device_name : "未命名",
               device->mac_address ? device->mac_address : "无",
               device->auxiliary_mac_count,
               device->device_type ? device->device_type : "未知",
               device->group_count);
        for (size_t i = 0; i < device->auxiliary_mac_count; i++) {
            printf("  - 绑定辅助 MAC[%zu]: %s\n", i + 1, device->auxiliary_macs[i]);
        }
        for (size_t i = 0; i < device->group_count; i++) {
            printf("  - 设备组策略命中: %s\n", device->groups[i]);
        }
        // 如设备绑定了关联使用人，可通过 eidmpOwnerUserID -> eidmpUserID 直接在 LDAP 侧反查归属人员
        if (device->owner_user_id && device->owner_user_id[0] != '\0') {
            eidmp_user_entry_t *owner = NULL;
            if (eidmp_ldap_get_user_by_id(ctx, "ou=Users,dc=eidmp,dc=com", device->owner_user_id, &owner) == EIDMP_OK && owner) {
                printf("  - 关联使用人反查命中: %s (%s, user_id=%s)\n",
                       owner->cn ? owner->cn : "未知",
                       owner->uid ? owner->uid : "未知",
                       owner->user_id ? owner->user_id : device->owner_user_id);
                eidmp_ldap_free_user(owner);
            }
        }
        access_granted = 0;
    }

    eidmp_ldap_free_device(device);
    return access_granted;
}

/**
 * @brief 模拟 AC 准入鉴权核心逻辑
 * @param[in] username 终端用户输入的登录名
 * @param[in] mac_or_uuid 可选受控设备标识（MAC 或设备 UUID，传 NULL 时仅校验用户）
 * @return 0 放行准入；-1 拒绝准入
 */
int ac_simulate_admission(const char *username, const char *mac_or_uuid) {
    printf("[AC 控制器] 接收到终端上线认证请求，用户名: %s\n", username);

    // 1. 组装设备端 LDAP 连接配置
    eidmp_ldap_config_t config = {
        .host = "127.0.0.1",
        .port = 389,
        .enc_mode = EIDMP_ENC_STARTTLS,
        .insecure_skip_verify = false, // 严格校验：只需从平台导入一份 CA 根证书（ca_cert）
        .ca_cert_path = "/etc/openldap/certs/ldap-ca.crt",
        .bind_dn = "cn=ac_01,ou=ServiceAccounts,dc=eidmp,dc=com", // 由【接入管理】凭据弹窗复制
        .bind_password = "SecretPassword123", // 真实场景中由硬件 SE/TPM 解密
        .timeout_seconds = 3
    };

    eidmp_ldap_ctx_t *ctx = NULL;

    // 2. 初始化网络会话与 TLS 升级
    if (eidmp_ldap_init(&ctx, &config) != EIDMP_OK) {
        fprintf(stderr, "[AC 警告] 无法连接到 EIDMP 目录服务器，启动逃生策略或拒绝接入\n");
        return -1;
    }

    // 3. 服务账号认证绑定
    if (eidmp_ldap_bind(ctx) != EIDMP_OK) {
        fprintf(stderr, "[AC 错误] LDAP 服务账号认证失败\n");
        eidmp_ldap_destroy(ctx);
        return -1;
    }

    // 4. 精准检索用户信息
    eidmp_user_entry_t *user = NULL;
    int rc = eidmp_ldap_get_user_by_uid(ctx, "ou=Users,dc=eidmp,dc=com", username, &user);

    int access_granted = -1;

    if (rc == EIDMP_OK && user != NULL) {
        if (user->is_locked) {
            printf("[AC 策略] 用户 [%s] 处于待激活保护/锁定状态 (业务状态: %s)，禁止访问企业内网！\n",
                   user->uid, user->employee_type ? user->employee_type : "LOCKED");
            access_granted = -1;
        } else {
            printf("[AC 策略] 用户 [%s] (姓名: %s, 部门: %s, 状态: %s) 校验通过，下发 VLAN 10 访问权限。\n",
                   user->uid,
                   user->cn ? user->cn : "未知",
                   user->department_name ? user->department_name : "默认部门",
                   user->employee_type ? user->employee_type : "NORMAL");
            access_granted = 0;
        }
        eidmp_ldap_free_user(user);
    } else {
        printf("[AC 策略] 目录树中未查找到用户 [%s]，拒绝上线。\n", username);
        access_granted = -1;
    }

    // 5. 若终端携带 MAC 或证书 UUID，联动校验受控设备准入状态与所属设备组
    if (access_granted == 0 && mac_or_uuid != NULL && strlen(mac_or_uuid) > 0) {
        access_granted = ac_simulate_device_check(ctx, mac_or_uuid);
    }

    // 6. 销毁会话资源 (高频并发下可放入空闲长连接池复用)
    eidmp_ldap_destroy(ctx);
    return access_granted;
}

int main(int argc, char *argv[]) {
    const char *test_user = (argc > 1) ? argv[1] : "zhangsan";
    const char *test_device = (argc > 2) ? argv[2] : NULL;
    printf("=== AC 网络控制器设备内嵌 LDAP 准入鉴权模拟 ===\n");
    int ret = ac_simulate_admission(test_user, test_device);
    printf("最终处理决策: %s\n", (ret == 0) ? "【准入放行】" : "【拒绝访问】");
    return (ret == 0) ? 0 : 1;
}
