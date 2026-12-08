#ifndef CERTSERVERS_COMMON_TYPES_H
#define CERTSERVERS_COMMON_TYPES_H

#include <stdint.h>

/* 与 MariaDB BIGINT UNSIGNED 对应；0 表示无效 ID。 */
typedef uint64_t cis_id_t;

/* 乐观并发控制版本号；从 1 开始，0 表示未初始化。 */
typedef uint64_t cis_version_t;

/* UTC Unix 毫秒；0 表示未设置。 */
typedef int64_t cis_timestamp_t;

#endif /* CERTSERVERS_COMMON_TYPES_H */
