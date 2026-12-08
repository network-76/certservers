#ifndef CERTSERVERS_COMMON_ID_H
#define CERTSERVERS_COMMON_ID_H

#include <stdint.h>

#include "certservers/common/types.h"

typedef struct {
    uint8_t bytes[16];
} cis_uuid_t;

typedef cis_uuid_t cis_request_id_t;
typedef cis_uuid_t cis_correlation_id_t;

/* 全局唯一、销毁后不复用；不等同于 SDF 设备内部密钥索引。 */
typedef struct {
    uint8_t bytes[16];
} cis_key_id_t;

typedef struct {
    cis_id_t id;
    cis_version_t version;
} cis_object_ref_t;

typedef struct {
    cis_id_t application_id;
    cis_version_t version;
} cis_application_ref_t;

typedef struct {
    cis_id_t certificate_id;
    cis_version_t version;
} cis_certificate_ref_t;

typedef struct {
    cis_id_t task_id;
} cis_task_ref_t;

#endif /* CERTSERVERS_COMMON_ID_H */
