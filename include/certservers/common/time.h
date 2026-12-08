#ifndef CERTSERVERS_COMMON_TIME_H
#define CERTSERVERS_COMMON_TIME_H

#include <stdint.h>

#include "certservers/common/types.h"

/*
 * 单调时钟纳秒值，仅用于进程内超时和耗时计算。
 * 不得持久化、序列化为业务时间或对外展示。
 */
typedef uint64_t cis_monotonic_ns_t;

#endif /* CERTSERVERS_COMMON_TIME_H */
