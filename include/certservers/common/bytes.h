#ifndef CERTSERVERS_COMMON_BYTES_H
#define CERTSERVERS_COMMON_BYTES_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    const uint8_t *data;
    size_t len;
} cis_bytes_view_t;

typedef struct {
    uint8_t *data;
    size_t capacity;
    size_t len;
} cis_mut_bytes_t;

/* 拥有型字节对象必须由创建模块提供的配套函数释放。 */
typedef struct {
    uint8_t *data;
    size_t len;
    size_t capacity;
} cis_bytes_t;

#endif /* CERTSERVERS_COMMON_BYTES_H */
