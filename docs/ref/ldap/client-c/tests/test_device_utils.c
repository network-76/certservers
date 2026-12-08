/**
 * @file test_device_utils.c
 * @brief EIDMP C 语言客户端受控设备与设备组工具纯 C 单元测试
 * @note 不依赖外部测试框架，直接链接 libeidmp-ldap.a 运行；单文件行数约束：不超过 700 行
 */

#include "eidmp_internal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_tests_run = 0;
static int g_tests_failed = 0;

#define EXPECT_TRUE(cond, msg) do { \
    g_tests_run++; \
    if (!(cond)) { \
        fprintf(stderr, "[FAIL] %s (line %d)\n", (msg), __LINE__); \
        g_tests_failed++; \
    } \
} while (0)

#define EXPECT_EQ_INT(actual, expected, msg) do { \
    int _a = (actual); \
    int _e = (expected); \
    g_tests_run++; \
    if (_a != _e) { \
        fprintf(stderr, "[FAIL] %s: actual=%d expected=%d (line %d)\n", (msg), _a, _e, __LINE__); \
        g_tests_failed++; \
    } \
} while (0)

#define EXPECT_EQ_STR(actual, expected, msg) do { \
    const char *_a = (actual); \
    const char *_e = (expected); \
    g_tests_run++; \
    if (!_a || !_e || strcmp(_a, _e) != 0) { \
        fprintf(stderr, "[FAIL] %s: actual=\"%s\" expected=\"%s\" (line %d)\n", \
                (msg), _a ? _a : "(null)", _e ? _e : "(null)", __LINE__); \
        g_tests_failed++; \
    } \
} while (0)

/* 1. 测试 MAC 归一化 */
static void test_normalize_mac(void) {
    char out[32];

    EXPECT_EQ_INT(eidmp_normalize_mac("AA:BB:CC:DD:EE:FF", out, sizeof(out)), EIDMP_OK, "冒号大写 MAC");
    EXPECT_EQ_STR(out, "aa:bb:cc:dd:ee:ff", "冒号大写 MAC 结果");

    EXPECT_EQ_INT(eidmp_normalize_mac("AA-BB-CC-DD-EE-FF", out, sizeof(out)), EIDMP_OK, "连字符大写 MAC");
    EXPECT_EQ_STR(out, "aa:bb:cc:dd:ee:ff", "连字符大写 MAC 结果");

    EXPECT_EQ_INT(eidmp_normalize_mac("  aabbccddeeff  ", out, sizeof(out)), EIDMP_OK, "纯十六进制带空白 MAC");
    EXPECT_EQ_STR(out, "aa:bb:cc:dd:ee:ff", "纯十六进制 MAC 结果");

    EXPECT_EQ_INT(eidmp_normalize_mac("aabb.ccdd.eeff", out, sizeof(out)), EIDMP_OK, "点分小写 MAC");
    EXPECT_EQ_STR(out, "aa:bb:cc:dd:ee:ff", "点分小写 MAC 结果");

    EXPECT_EQ_INT(eidmp_normalize_mac("  AABB.CCDD.EEFF  ", out, sizeof(out)), EIDMP_OK, "点分大写带空白 MAC");
    EXPECT_EQ_STR(out, "aa:bb:cc:dd:ee:ff", "点分大写 MAC 结果");

    EXPECT_EQ_INT(eidmp_normalize_mac("aa:bb", out, sizeof(out)), EIDMP_ERR_INVALID_PARAM, "非法长度 MAC");
    EXPECT_EQ_INT(eidmp_normalize_mac("gg:bb:cc:dd:ee:ff", out, sizeof(out)), EIDMP_ERR_INVALID_PARAM, "非法字符 MAC");
    EXPECT_EQ_INT(eidmp_normalize_mac("aa:bb-cc:dd:ee:ff", out, sizeof(out)), EIDMP_ERR_INVALID_PARAM, "混用分隔符 MAC");
    EXPECT_EQ_INT(eidmp_normalize_mac("aabb:ccdd.eeff", out, sizeof(out)), EIDMP_ERR_INVALID_PARAM, "点分与冒号混用 MAC");
    EXPECT_EQ_INT(eidmp_normalize_mac("aabb.ccdd.ee", out, sizeof(out)), EIDMP_ERR_INVALID_PARAM, "点分长度不足 MAC");
    EXPECT_EQ_INT(eidmp_normalize_mac("AA:BB:CC:DD:EE:FF", out, 17), EIDMP_ERR_INVALID_PARAM, "缓冲区不足 MAC");
    EXPECT_EQ_INT(eidmp_normalize_mac(NULL, out, sizeof(out)), EIDMP_ERR_INVALID_PARAM, "空指针 MAC");
}

/* 2. 测试 UUID 归一化 */
static void test_normalize_uuid(void) {
    char out[32];

    EXPECT_EQ_INT(eidmp_normalize_uuid("  dev-0001  ", out, sizeof(out)), EIDMP_OK, "去空白转大写 UUID");
    EXPECT_EQ_STR(out, "DEV-0001", "UUID 归一化结果");

    EXPECT_EQ_INT(eidmp_normalize_uuid("", out, sizeof(out)), EIDMP_ERR_INVALID_PARAM, "空字符串 UUID");
    EXPECT_EQ_INT(eidmp_normalize_uuid("   \t  ", out, sizeof(out)), EIDMP_ERR_INVALID_PARAM, "纯空白 UUID");
    EXPECT_EQ_INT(eidmp_normalize_uuid("DEV-0001", out, 5), EIDMP_ERR_INVALID_PARAM, "缓冲区不足 UUID");
    EXPECT_EQ_INT(eidmp_normalize_uuid(NULL, out, sizeof(out)), EIDMP_ERR_INVALID_PARAM, "空指针 UUID");
}

/* 3. 测试空组占位 DN 过滤 */
static void test_placeholder_member_dn(void) {
    const char *root_dn = "dc=eidmp,dc=com";

    EXPECT_TRUE(eidmp_is_placeholder_member_dn("cn=admin,dc=eidmp,dc=com", root_dn), "标准占位 DN");
    EXPECT_TRUE(eidmp_is_placeholder_member_dn("CN=ADMIN, DC=EIDMP, DC=COM", root_dn), "大写带空格占位 DN");
    EXPECT_TRUE(eidmp_is_placeholder_member_dn("cn=admin,dc=eidmp,dc=com", NULL), "无 root_dn 兜底识别占位 DN");

    EXPECT_TRUE(!eidmp_is_placeholder_member_dn("cn=DEV-0001,ou=Devices,dc=eidmp,dc=com", root_dn), "正常设备成员 DN");
    EXPECT_TRUE(!eidmp_is_placeholder_member_dn("cn=ADMIN-PC,ou=Devices,dc=eidmp,dc=com", root_dn), "ADMIN 前缀设备严防误判");
    EXPECT_TRUE(!eidmp_is_placeholder_member_dn("cn=admin,ou=Devices,dc=eidmp,dc=com", root_dn), "ou=Devices 下同名设备不误判");
    EXPECT_TRUE(!eidmp_is_placeholder_member_dn(NULL, root_dn), "空指针占位 DN 判定");
}

/* 4. 测试 RDN 提取与根 DN 提取 */
static void test_rdn_and_root_dn(void) {
    char out[64];

    EXPECT_EQ_INT(eidmp_extract_cn_rdn("cn=DEV-0001,ou=Devices,dc=eidmp,dc=com", out, sizeof(out)), EIDMP_OK, "标准设备 DN 提取");
    EXPECT_EQ_STR(out, "DEV-0001", "标准设备 DN RDN 值");

    EXPECT_EQ_INT(eidmp_extract_cn_rdn("cn=DEV\\,01\\+A,ou=Devices,dc=eidmp,dc=com", out, sizeof(out)), EIDMP_OK, "转义字符 RDN 提取");
    EXPECT_EQ_STR(out, "DEV,01+A", "转义字符还原值");

    EXPECT_EQ_INT(eidmp_extract_cn_rdn("CN=DEV\\\\01\\=Z,ou=Devices,dc=eidmp,dc=com", out, sizeof(out)), EIDMP_OK, "反斜杠等号转义还原");
    EXPECT_EQ_STR(out, "DEV\\01=Z", "反斜杠等号还原值");

    EXPECT_EQ_INT(eidmp_extract_cn_rdn("uid=zhangsan,ou=Users,dc=eidmp,dc=com", out, sizeof(out)), EIDMP_ERR_INVALID_PARAM, "非 cn RDN 返回错误");

    EXPECT_EQ_STR(eidmp_extract_root_dn("ou=Devices,dc=eidmp,dc=com"), "dc=eidmp,dc=com", "剥离 ou=Devices 提取根 DN");
    EXPECT_EQ_STR(eidmp_extract_root_dn("OU=DeviceGroups, dc=eidmp,dc=com"), "dc=eidmp,dc=com", "大写 OU 剥离提取根 DN");
    EXPECT_EQ_STR(eidmp_extract_root_dn("dc=eidmp,dc=com"), "dc=eidmp,dc=com", "已是根 DN 保持原样");
}

/* 5. 测试空指针与满字段结构体内存释放安全（配合 Valgrind 校验 0 泄漏） */
static void test_memory_free_safety(void) {
    eidmp_ldap_free_user(NULL);
    eidmp_ldap_free_device(NULL);
    eidmp_ldap_free_device_group(NULL);

    // 构造含 user_id (eidmpUserID) 的满字段用户结构体
    eidmp_user_entry_t *usr = (eidmp_user_entry_t *)calloc(1, sizeof(eidmp_user_entry_t));
    EXPECT_TRUE(usr != NULL, "分配满字段用户结构体");
    if (usr) {
        usr->user_id = eidmp_strdup("550e8400-e29b-41d4-a716-446655440001");
        usr->uid = eidmp_strdup("zhangsan");
        usr->cn = eidmp_strdup("张三");
        usr->gender = eidmp_strdup("男");
        usr->mail = eidmp_strdup("zhangsan@eidmp.com");
        usr->telephone = eidmp_strdup("13800000001");
        usr->department_number = eidmp_strdup("DEV");
        usr->department_name = eidmp_strdup("研发部");
        usr->employee_type = eidmp_strdup("NORMAL");
        usr->groups = (char **)calloc(2, sizeof(char *));
        usr->groups[0] = eidmp_strdup("DEV_GRP (研发组)");
        usr->group_count = 1;
        eidmp_ldap_free_user(usr);
    }

    // 构造满字段受控设备结构体
    eidmp_device_entry_t *dev = (eidmp_device_entry_t *)calloc(1, sizeof(eidmp_device_entry_t));
    EXPECT_TRUE(dev != NULL, "分配满字段设备结构体");
    if (dev) {
        dev->device_uuid = eidmp_strdup("DEV-0001");
        dev->device_name = eidmp_strdup("核心接入交换机");
        dev->device_type = eidmp_strdup("NETWORK.SWITCH");
        dev->category_path = eidmp_strdup("/1/3/");
        dev->device_os = eidmp_strdup("OTHER:VRP8");
        dev->manufacturer = eidmp_strdup("Huawei");
        dev->product_model = eidmp_strdup("S5735");
        dev->serial_number = eidmp_strdup("SN-123456");
        dev->mac_address = eidmp_strdup("aa:bb:cc:dd:ee:ff");
        dev->auxiliary_macs = (char **)calloc(3, sizeof(char *));
        dev->auxiliary_macs[0] = eidmp_strdup("02:11:22:33:44:55");
        dev->auxiliary_macs[1] = eidmp_strdup("02:11:22:33:44:66");
        dev->auxiliary_mac_count = 2;
        dev->owner_user_id = eidmp_strdup("1001");
        dev->ownership_type = eidmp_strdup("COMPANY");
        dev->dept_id = eidmp_strdup("10");
        dev->device_status = eidmp_strdup("ACTIVE");
        dev->is_active = true;
        dev->groups = (char **)calloc(3, sizeof(char *));
        dev->groups[0] = eidmp_strdup("CORE_SW (核心网络设备组)");
        dev->groups[1] = eidmp_strdup("FLOOR_1");
        dev->group_count = 2;
        eidmp_ldap_free_device(dev);
    }

    // 构造空设备结构体
    eidmp_device_entry_t *empty_dev = (eidmp_device_entry_t *)calloc(1, sizeof(eidmp_device_entry_t));
    eidmp_ldap_free_device(empty_dev);

    // 构造满字段设备组结构体
    eidmp_device_group_entry_t *grp = (eidmp_device_group_entry_t *)calloc(1, sizeof(eidmp_device_group_entry_t));
    EXPECT_TRUE(grp != NULL, "分配满字段设备组结构体");
    if (grp) {
        grp->group_code = eidmp_strdup("WIFI_AP_GROUP");
        grp->description = eidmp_strdup("无线接入点设备组");
        grp->member_uuids = (char **)calloc(3, sizeof(char *));
        grp->member_uuids[0] = eidmp_strdup("DEV-0001");
        grp->member_uuids[1] = eidmp_strdup("DEV-0002");
        grp->member_count = 2;
        eidmp_ldap_free_device_group(grp);
    }

    // 构造空成员设备组结构体
    eidmp_device_group_entry_t *empty_grp = (eidmp_device_group_entry_t *)calloc(1, sizeof(eidmp_device_group_entry_t));
    if (empty_grp) {
        empty_grp->group_code = eidmp_strdup("EMPTY_GROUP");
        empty_grp->member_uuids = NULL;
        empty_grp->member_count = 0;
        eidmp_ldap_free_device_group(empty_grp);
    }
}

static int dummy_device_cb(const eidmp_device_entry_t *device, void *userdata) {
    (void)device;
    (void)userdata;
    return 0;
}

static int dummy_group_cb(const eidmp_device_group_entry_t *group, void *userdata) {
    (void)group;
    (void)userdata;
    return 0;
}

/* 6. 测试公开设备与按 user_id 查询 API 的参数与未绑定状态校验兜底 */
static void test_public_api_param_guards(void) {
    eidmp_device_entry_t *out_dev = NULL;
    eidmp_user_entry_t *out_user = NULL;
    struct eidmp_ldap_ctx unbound_ctx;
    memset(&unbound_ctx, 0, sizeof(unbound_ctx));

    // 空 ctx
    EXPECT_EQ_INT(eidmp_ldap_get_user_by_id(NULL, "ou=Users,dc=eidmp,dc=com", "550e8400-e29b-41d4-a716-446655440001", &out_user),
                  EIDMP_ERR_INVALID_PARAM, "get_user_by_id 空 ctx");
    EXPECT_EQ_INT(eidmp_ldap_get_device_by_mac(NULL, "ou=Devices,dc=eidmp,dc=com", "aa:bb:cc:dd:ee:ff", &out_dev),
                  EIDMP_ERR_INVALID_PARAM, "get_device_by_mac 空 ctx");
    EXPECT_EQ_INT(eidmp_ldap_get_device_by_uuid(NULL, "ou=Devices,dc=eidmp,dc=com", "DEV-0001", &out_dev),
                  EIDMP_ERR_INVALID_PARAM, "get_device_by_uuid 空 ctx");
    EXPECT_EQ_INT(eidmp_ldap_search_devices_paged(NULL, "ou=Devices,dc=eidmp,dc=com", NULL, 50, dummy_device_cb, NULL),
                  EIDMP_ERR_INVALID_PARAM, "search_devices_paged 空 ctx");
    EXPECT_EQ_INT(eidmp_ldap_search_device_groups_paged(NULL, "ou=DeviceGroups,dc=eidmp,dc=com", NULL, 50, dummy_group_cb, NULL),
                  EIDMP_ERR_INVALID_PARAM, "search_device_groups_paged 空 ctx");

    // 未绑定 ctx
    EXPECT_EQ_INT(eidmp_ldap_get_user_by_id(&unbound_ctx, "ou=Users,dc=eidmp,dc=com", "550e8400-e29b-41d4-a716-446655440001", &out_user),
                  EIDMP_ERR_INVALID_PARAM, "get_user_by_id 未绑定 ctx");
    EXPECT_EQ_INT(eidmp_ldap_get_user_by_id(&unbound_ctx, "ou=Users,dc=eidmp,dc=com", "", &out_user),
                  EIDMP_ERR_INVALID_PARAM, "get_user_by_id 空 user_id");
    EXPECT_EQ_INT(eidmp_ldap_get_device_by_mac(&unbound_ctx, "ou=Devices,dc=eidmp,dc=com", "aa:bb:cc:dd:ee:ff", &out_dev),
                  EIDMP_ERR_INVALID_PARAM, "get_device_by_mac 未绑定 ctx");
    EXPECT_EQ_INT(eidmp_ldap_get_device_by_uuid(&unbound_ctx, "ou=Devices,dc=eidmp,dc=com", "DEV-0001", &out_dev),
                  EIDMP_ERR_INVALID_PARAM, "get_device_by_uuid 未绑定 ctx");
    EXPECT_EQ_INT(eidmp_ldap_search_devices_paged(&unbound_ctx, "ou=Devices,dc=eidmp,dc=com", NULL, 50, dummy_device_cb, NULL),
                  EIDMP_ERR_INVALID_PARAM, "search_devices_paged 未绑定 ctx");
    EXPECT_EQ_INT(eidmp_ldap_search_device_groups_paged(&unbound_ctx, "ou=DeviceGroups,dc=eidmp,dc=com", NULL, 50, dummy_group_cb, NULL),
                  EIDMP_ERR_INVALID_PARAM, "search_device_groups_paged 未绑定 ctx");

    // 空 base_dn / 空回调
    EXPECT_EQ_INT(eidmp_ldap_get_device_by_mac(&unbound_ctx, NULL, "aa:bb:cc:dd:ee:ff", &out_dev),
                  EIDMP_ERR_INVALID_PARAM, "get_device_by_mac 空 base_dn");
    EXPECT_EQ_INT(eidmp_ldap_search_devices_paged(&unbound_ctx, "ou=Devices,dc=eidmp,dc=com", NULL, 50, NULL, NULL),
                  EIDMP_ERR_INVALID_PARAM, "search_devices_paged 空 callback");
    EXPECT_EQ_INT(eidmp_ldap_search_device_groups_paged(&unbound_ctx, "ou=DeviceGroups,dc=eidmp,dc=com", NULL, 50, NULL, NULL),
                  EIDMP_ERR_INVALID_PARAM, "search_device_groups_paged 空 callback");
}

int main(void) {
    printf("=== 运行 EIDMP client-c 受控设备模块单元测试 ===\n");
    test_normalize_mac();
    test_normalize_uuid();
    test_placeholder_member_dn();
    test_rdn_and_root_dn();
    test_memory_free_safety();
    test_public_api_param_guards();

    printf("总计执行断言: %d，失败: %d\n", g_tests_run, g_tests_failed);
    if (g_tests_failed == 0) {
        printf("[PASS] 全部受控设备单元测试通过！\n");
        return 0;
    }
    fprintf(stderr, "[FAIL] 存在 %d 项测试失败！\n", g_tests_failed);
    return 1;
}
