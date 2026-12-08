#ifndef CERTSERVERS_COMMON_STRING_H
#define CERTSERVERS_COMMON_STRING_H

#include <stddef.h>

typedef struct {
    const char *data;
    size_t len;
} cis_str_view_t;

typedef struct {
    char *data;
    size_t capacity;
    size_t len;
} cis_mut_str_t;

/* 拥有型字符串必须由创建模块提供的配套函数释放。 */
typedef struct {
    char *data;
    size_t len;
    size_t capacity;
} cis_string_t;

#endif /* CERTSERVERS_COMMON_STRING_H */
