/**
 * @file eidmp_search.c
 * @brief EIDMP C 语言客户端单用户精准检索与 RFC 2696 分页遍历实现
 * @note 单文件行数约束：不超过 700 行
 */

#include "eidmp_internal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/time.h>

/**
 * @brief 按 RFC 4515 转义过滤器断言值中的特殊字符，防止 LDAP 过滤器注入
 */
int eidmp_escape_filter_value(const char *src, char *dst, size_t dst_size) {
    static const char hex[] = "0123456789ABCDEF";
    size_t used = 0;

    if (!src || !dst || dst_size == 0) {
        return -1;
    }

    for (size_t i = 0; src[i] != '\0'; i++) {
        unsigned char c = (unsigned char)src[i];
        size_t need = (c == '(' || c == ')' || c == '*' || c == '\\') ? 3 : 1;
        if (used + need + 1 > dst_size) {
            return -1;
        }
        if (need == 3) {
            dst[used++] = '\\';
            dst[used++] = hex[c >> 4];
            dst[used++] = hex[c & 0x0F];
        } else {
            dst[used++] = (char)c;
        }
    }
    dst[used] = '\0';
    return 0;
}

/**
 * @brief 将单个 LDAPMessage 条目反序列化为 eidmp_user_entry_t 结构体
 */
static int parse_user_entry(LDAP *ld, LDAPMessage *entry, eidmp_user_entry_t **out_user) {
    if (!ld || !entry || !out_user) {
        return EIDMP_ERR_INVALID_PARAM;
    }

    eidmp_user_entry_t *user = (eidmp_user_entry_t *)calloc(1, sizeof(eidmp_user_entry_t));
    if (!user) {
        return EIDMP_ERR_NOMEM;
    }

    BerElement *ber = NULL;
    char *attr = ldap_first_attribute(ld, entry, &ber);

    while (attr != NULL) {
        struct berval **vals = ldap_get_values_len(ld, entry, attr);
        if (vals && vals[0] && vals[0]->bv_val) {
            if (strcasecmp(attr, "eidmpUserID") == 0) {
                user->user_id = eidmp_strdup(vals[0]->bv_val);
            } else if (strcasecmp(attr, "uid") == 0) {
                user->uid = eidmp_strdup(vals[0]->bv_val);
            } else if (strcasecmp(attr, "cn") == 0) {
                user->cn = eidmp_strdup(vals[0]->bv_val);
            } else if (strcasecmp(attr, "gender") == 0) {
                user->gender = eidmp_strdup(vals[0]->bv_val);
            } else if (strcasecmp(attr, "mail") == 0) {
                user->mail = eidmp_strdup(vals[0]->bv_val);
            } else if (strcasecmp(attr, "telephoneNumber") == 0) {
                user->telephone = eidmp_strdup(vals[0]->bv_val);
            } else if (strcasecmp(attr, "departmentNumber") == 0) {
                user->department_number = eidmp_strdup(vals[0]->bv_val);
            } else if (strcasecmp(attr, "ou") == 0) {
                user->department_name = eidmp_strdup(vals[0]->bv_val);
            } else if (strcasecmp(attr, "employeeType") == 0) {
                user->employee_type = eidmp_strdup(vals[0]->bv_val);
                if (vals[0]->bv_len > 0 && strcasecmp(vals[0]->bv_val, "PENDING_ACTIVE") == 0) {
                    user->is_locked = true;
                }
            } else if (strcasecmp(attr, "shadowExpire") == 0) {
                // 平台停用/离职写 shadowExpire=1，正常写 -1；非 -1 即不可准入
                if (vals[0]->bv_len > 0 && strcmp(vals[0]->bv_val, "-1") != 0) {
                    user->is_locked = true;
                }
            } else if (strcasecmp(attr, "pwdAccountLockedTime") == 0) {
                // ppolicy 因密码连续失败锁定时写入的操作属性
                if (vals[0]->bv_len > 0) {
                    user->is_locked = true;
                }
            } else if (strcasecmp(attr, "memberOf") == 0) {
                // 统计多值用户组数量并分配数组
                size_t count = 0;
                while (vals[count] != NULL) {
                    count++;
                }
                user->groups = (char **)calloc(count + 1, sizeof(char *));
                if (user->groups) {
                    for (size_t i = 0; i < count; i++) {
                        user->groups[i] = eidmp_strdup(vals[i]->bv_val);
                    }
                    user->group_count = count;
                }
            }
            ldap_value_free_len(vals);
        }
        ldap_memfree(attr);
        attr = ldap_next_attribute(ld, entry, ber);
    }

    if (ber) {
        ber_free(ber, 0);
    }

    *out_user = user;
    return EIDMP_OK;
}

/**
 * @brief 反向查询用户所属的用户组列表 (针对未启用 memberof overlay 时的通用兼容方案)
 */
static void populate_user_groups_reverse(
    eidmp_ldap_ctx_t *ctx,
    const char *base_dn,
    const char *user_dn,
    eidmp_user_entry_t *user
) {
    if (!ctx || !ctx->ld || !user_dn || !user) {
        return;
    }

    // 计算搜索根基：若 base_dn 为 ou=Users,dc=eidmp,dc=com，剥离首级容器提取 dc=eidmp,dc=com
    const char *search_root = eidmp_extract_root_dn(base_dn);
    if (!search_root) {
        return;
    }

    // 构造反向组过滤条件 (匹配 member 或 uniqueMember)，DN 需按 RFC 4515 转义
    char escaped_dn[512];
    if (eidmp_escape_filter_value(user_dn, escaped_dn, sizeof(escaped_dn)) != 0) {
        return;
    }
    char group_filter[1200];
    int n = snprintf(group_filter, sizeof(group_filter),
                     "(&(objectClass=groupOfNames)(|(member=%s)(uniqueMember=%s)))",
                     escaped_dn, escaped_dn);
    if (n < 0 || (size_t)n >= sizeof(group_filter)) {
        return;
    }

    char *group_attrs[] = {"cn", "description", NULL};
    struct timeval tv = {2, 0};

    LDAPMessage *result = NULL;
    int rc = ldap_search_ext_s(
        ctx->ld,
        search_root,
        LDAP_SCOPE_SUBTREE,
        group_filter,
        group_attrs,
        0,
        NULL,
        NULL,
        &tv,
        50,             /* 最多返回 50 个用户组 */
        &result
    );

    if (rc != LDAP_SUCCESS || !result) {
        if (result) ldap_msgfree(result);
        return;
    }

    int count = ldap_count_entries(ctx->ld, result);
    if (count > 0) {
        user->groups = (char **)calloc(count + 1, sizeof(char *));
        if (user->groups) {
            size_t idx = 0;
            LDAPMessage *g_entry = ldap_first_entry(ctx->ld, result);
            while (g_entry != NULL && idx < (size_t)count) {
                char *g_dn = ldap_get_dn(ctx->ld, g_entry);
                if (g_dn) {
                    struct berval **desc_vals = ldap_get_values_len(ctx->ld, g_entry, "description");
                    struct berval **cn_vals = ldap_get_values_len(ctx->ld, g_entry, "cn");

                    char formatted[512];
                    if (desc_vals && desc_vals[0] && cn_vals && cn_vals[0]) {
                        snprintf(formatted, sizeof(formatted), "%s (%s)", cn_vals[0]->bv_val, desc_vals[0]->bv_val);
                    } else if (cn_vals && cn_vals[0]) {
                        snprintf(formatted, sizeof(formatted), "%s", cn_vals[0]->bv_val);
                    } else {
                        snprintf(formatted, sizeof(formatted), "%s", g_dn);
                    }

                    user->groups[idx++] = eidmp_strdup(formatted);

                    if (desc_vals) ldap_value_free_len(desc_vals);
                    if (cn_vals) ldap_value_free_len(cn_vals);
                    ldap_memfree(g_dn);
                }
                g_entry = ldap_next_entry(ctx->ld, g_entry);
            }
            user->group_count = idx;
        }
    }

    ldap_msgfree(result);
}

/* 按给定过滤表达式执行单用户精准检索并反查用户组 */
static int search_single_user_by_filter(
    eidmp_ldap_ctx_t *ctx,
    const char *base_dn,
    const char *filter,
    eidmp_user_entry_t **out_user
) {
    // 查询的目标核心属性清单（含平台主键 eidmpUserID）
    char *attrs[] = {
        "eidmpUserID", "uid", "cn", "gender", "mail", "telephoneNumber",
        "departmentNumber", "ou", "memberOf", "shadowExpire", "pwdAccountLockedTime", "employeeType", NULL
    };

    struct timeval tv;
    tv.tv_sec = (ctx->config.timeout_seconds > 0) ? ctx->config.timeout_seconds : 3;
    tv.tv_usec = 0;

    LDAPMessage *result = NULL;
    int rc = ldap_search_ext_s(
        ctx->ld,
        base_dn,
        LDAP_SCOPE_SUBTREE,
        (char *)filter,
        attrs,
        0,                      /* attrsonly: 0 返回属性值 */
        NULL,                   /* serverctrls */
        NULL,                   /* clientctrls */
        &tv,                    /* 超时阈值 */
        1,                      /* sizelimit: 最多返回 1 条 */
        &result
    );

    if (rc != LDAP_SUCCESS) {
        if (result) {
            ldap_msgfree(result);
        }
        return eidmp_map_ldap_error(rc);
    }

    int entry_count = ldap_count_entries(ctx->ld, result);
    if (entry_count <= 0) {
        ldap_msgfree(result);
        return EIDMP_ERR_NOT_FOUND;
    }

    LDAPMessage *entry = ldap_first_entry(ctx->ld, result);
    if (!entry) {
        ldap_msgfree(result);
        return EIDMP_ERR_NOT_FOUND;
    }

    int parse_rc = parse_user_entry(ctx->ld, entry, out_user);
    if (parse_rc == EIDMP_OK && *out_user && (*out_user)->group_count == 0) {
        char *user_dn = ldap_get_dn(ctx->ld, entry);
        if (user_dn) {
            populate_user_groups_reverse(ctx, base_dn, user_dn, *out_user);
            ldap_memfree(user_dn);
        }
    }
    ldap_msgfree(result);

    return parse_rc;
}

/**
 * @brief 单用户精准匹配检索实现（按 uid）
 */
int eidmp_search_single_user(
    eidmp_ldap_ctx_t *ctx,
    const char *base_dn,
    const char *uid,
    eidmp_user_entry_t **out_user
) {
    if (out_user) {
        *out_user = NULL;
    }
    if (!ctx || !ctx->ld || !ctx->is_bound || !base_dn || !uid || uid[0] == '\0' || !out_user) {
        return EIDMP_ERR_INVALID_PARAM;
    }

    // 构造准入查询过滤器，终端输入的用户名必须先按 RFC 4515 转义
    char escaped_uid[512];
    if (eidmp_escape_filter_value(uid, escaped_uid, sizeof(escaped_uid)) != 0) {
        return EIDMP_ERR_INVALID_PARAM;
    }
    char filter[1024];
    int n = snprintf(filter, sizeof(filter), "(&(objectClass=inetOrgPerson)(uid=%s))", escaped_uid);
    if (n < 0 || (size_t)n >= sizeof(filter)) {
        return EIDMP_ERR_INVALID_PARAM;
    }

    return search_single_user_by_filter(ctx, base_dn, filter, out_user);
}

/**
 * @brief 按平台用户主键 (eidmpUserID) 精准检索用户（用于由受控设备 eidmpOwnerUserID 反查使用人）
 */
int eidmp_search_user_by_id(
    eidmp_ldap_ctx_t *ctx,
    const char *base_dn,
    const char *user_id,
    eidmp_user_entry_t **out_user
) {
    if (out_user) {
        *out_user = NULL;
    }
    if (!ctx || !ctx->ld || !ctx->is_bound || !base_dn || !user_id || user_id[0] == '\0' || !out_user) {
        return EIDMP_ERR_INVALID_PARAM;
    }

    char escaped_id[512];
    if (eidmp_escape_filter_value(user_id, escaped_id, sizeof(escaped_id)) != 0) {
        return EIDMP_ERR_INVALID_PARAM;
    }
    char filter[1024];
    int n = snprintf(filter, sizeof(filter), "(&(objectClass=inetOrgPerson)(eidmpUserID=%s))", escaped_id);
    if (n < 0 || (size_t)n >= sizeof(filter)) {
        return EIDMP_ERR_INVALID_PARAM;
    }

    return search_single_user_by_filter(ctx, base_dn, filter, out_user);
}

/**
 * @brief 带 RFC 2696 Simple Paged Results 分页控制的检索实现
 */
int eidmp_search_paged_internal(
    eidmp_ldap_ctx_t *ctx,
    const char *base_dn,
    const char *filter,
    int page_size,
    eidmp_page_callback_t callback,
    void *userdata
) {
    if (!ctx || !ctx->ld || !ctx->is_bound || !base_dn || !callback) {
        return EIDMP_ERR_INVALID_PARAM;
    }

    const char *actual_filter = (filter && strlen(filter) > 0) ? filter : "(objectClass=inetOrgPerson)";
    int actual_page_size = (page_size > 0) ? page_size : 200;

    char *attrs[] = {
        "eidmpUserID", "uid", "cn", "gender", "mail", "telephoneNumber",
        "departmentNumber", "ou", "memberOf", "shadowExpire", "pwdAccountLockedTime", "employeeType", NULL
    };

    struct berval curr_cookie;
    memset(&curr_cookie, 0, sizeof(curr_cookie));
    bool has_cookie = false;

    LDAPControl *page_ctrl = NULL;
    LDAPControl *server_ctrls[2] = {NULL, NULL};

    int total_rc = EIDMP_OK;
    bool more_pages = true;

    while (more_pages) {
        // 创建或更新带有 cookie 的分页控制块
        int rc = ldap_create_page_control(
            ctx->ld,
            actual_page_size,
            has_cookie ? &curr_cookie : NULL,
            1,                  /* isCritical = 1 */
            &page_ctrl
        );

        // 如果之前持有 cookie 堆内存，安全释放
        if (curr_cookie.bv_val != NULL) {
            ber_memfree(curr_cookie.bv_val);
            curr_cookie.bv_val = NULL;
            curr_cookie.bv_len = 0;
            has_cookie = false;
        }

        if (rc != LDAP_SUCCESS) {
            total_rc = EIDMP_ERR_SEARCH_FAILED;
            break;
        }

        server_ctrls[0] = page_ctrl;
        LDAPMessage *result = NULL;

        rc = ldap_search_ext_s(
            ctx->ld,
            base_dn,
            LDAP_SCOPE_SUBTREE,
            (char *)actual_filter,
            attrs,
            0,
            server_ctrls,
            NULL,
            NULL,
            0,
            &result
        );

        ldap_control_free(page_ctrl);
        page_ctrl = NULL;

        if (rc != LDAP_SUCCESS && rc != LDAP_PARTIAL_RESULTS) {
            if (result) {
                ldap_msgfree(result);
            }
            total_rc = eidmp_map_ldap_error(rc);
            break;
        }

        // 逐条处理当前页返回的条目
        LDAPMessage *entry = ldap_first_entry(ctx->ld, result);
        while (entry != NULL) {
            eidmp_user_entry_t *user = NULL;
            if (parse_user_entry(ctx->ld, entry, &user) == EIDMP_OK && user) {
                if (user->group_count == 0) {
                    char *user_dn = ldap_get_dn(ctx->ld, entry);
                    if (user_dn) {
                        populate_user_groups_reverse(ctx, base_dn, user_dn, user);
                        ldap_memfree(user_dn);
                    }
                }
                int cb_rc = callback(user, userdata);
                eidmp_ldap_free_user(user);
                if (cb_rc != 0) {
                    // 回调指示中止遍历
                    more_pages = false;
                    break;
                }
            }
            entry = ldap_next_entry(ctx->ld, entry);
        }

        if (!more_pages) {
            ldap_msgfree(result);
            break;
        }

        // 解析服务端返回的响应控制块获取下一次的 cookie
        LDAPControl **returned_ctrls = NULL;
        rc = ldap_parse_result(ctx->ld, result, NULL, NULL, NULL, NULL, &returned_ctrls, 0);
        ldap_msgfree(result);

        if (rc == LDAP_SUCCESS && returned_ctrls != NULL) {
            LDAPControl *page_resp_ctrl = ldap_control_find(LDAP_CONTROL_PAGEDRESULTS, returned_ctrls, NULL);
            if (page_resp_ctrl) {
                ber_int_t count = 0;
                rc = ldap_parse_pageresponse_control(ctx->ld, page_resp_ctrl, &count, &curr_cookie);
                if (rc == LDAP_SUCCESS && curr_cookie.bv_val != NULL && curr_cookie.bv_len > 0) {
                    has_cookie = true;
                }
            }
            ldap_controls_free(returned_ctrls);
        }

        // 如果服务端没有返回有效 cookie，说明全量遍历完毕
        if (!has_cookie) {
            more_pages = false;
        }
    }

    if (curr_cookie.bv_val != NULL) {
        ber_memfree(curr_cookie.bv_val);
        curr_cookie.bv_val = NULL;
        curr_cookie.bv_len = 0;
    }

    return total_rc;
}
