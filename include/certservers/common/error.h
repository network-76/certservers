#ifndef CERTSERVERS_COMMON_ERROR_H
#define CERTSERVERS_COMMON_ERROR_H

#include <stdint.h>

#include "certservers/common/status.h"

#define CIS_ERROR_KEY_MAX 64U
#define CIS_ERROR_FIELD_MAX 64U

typedef struct {
    cis_status_t code;
    uint32_t detail_code;
    uint8_t retryable; /* 0=false, 1=true */
    char message_key[CIS_ERROR_KEY_MAX];
    char field[CIS_ERROR_FIELD_MAX];
} cis_error_t;

#endif /* CERTSERVERS_COMMON_ERROR_H */
