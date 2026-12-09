/* 中文接口说明：本 Repository 借用调用方事务，不自行开启、提交或回滚事务。 */
#ifndef CERTSERVERS_MODULES_NETWORK_PORTS_NETWORK_AUTHORIZATION_H
#define CERTSERVERS_MODULES_NETWORK_PORTS_NETWORK_AUTHORIZATION_H

#include <stddef.h>
#include <stdint.h>

#include "certservers/platform/database/db.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CIS_AS_NETWORK_CODE_CAPACITY 65U
#define CIS_AS_NETWORK_NAME_CAPACITY 129U
#define CIS_AS_NETWORK_DESCRIPTION_CAPACITY 513U

typedef struct {
    uint64_t id;
    char network_code[CIS_AS_NETWORK_CODE_CAPACITY];
    char network_name[CIS_AS_NETWORK_NAME_CAPACITY];
    char description[CIS_AS_NETWORK_DESCRIPTION_CAPACITY];
    uint8_t enabled;
} cis_as_network_record_t;

typedef struct {
    cis_str_view_t network_code;
    cis_str_view_t network_name;
    cis_str_view_t description; /* data=NULL means SQL NULL */
} cis_as_network_input_t;

/*
 * Repository functions borrow the caller-owned transaction. They never
 * begin, commit, or roll back a transaction.
 */
cis_status_t cis_network_authorization_create_as_network(
    cis_db_txn_t *txn,
    const cis_as_network_input_t *input,
    uint64_t *out_network_id,
    cis_error_t *out_error
);

cis_status_t cis_network_authorization_set_as_network_enabled(
    cis_db_txn_t *txn,
    uint64_t network_id,
    uint8_t enabled,
    cis_error_t *out_error
);

cis_status_t cis_network_authorization_list_as_networks(
    cis_db_txn_t *txn,
    uint64_t offset,
    uint64_t limit,
    cis_as_network_record_t *records,
    size_t record_capacity,
    size_t *out_count,
    cis_error_t *out_error
);

cis_status_t cis_network_authorization_set_group_network(
    cis_db_txn_t *txn,
    uint64_t directory_group_id,
    uint64_t as_network_id,
    uint8_t enabled,
    cis_error_t *out_error
);

cis_status_t cis_network_authorization_is_group_allowed(
    cis_db_txn_t *txn,
    uint64_t directory_group_id,
    uint64_t as_network_id,
    uint8_t *out_allowed,
    cis_error_t *out_error
);

#ifdef __cplusplus
}
#endif

#endif /* CERTSERVERS_MODULES_NETWORK_PORTS_NETWORK_AUTHORIZATION_H */
