#include "certservers/common/error.h"

_Static_assert(sizeof(((cis_error_t *)0)->retryable) == 1U,
               "retryable flag must be one byte");
