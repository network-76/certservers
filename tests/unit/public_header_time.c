#include "certservers/common/time.h"

_Static_assert(sizeof(cis_monotonic_ns_t) == 8U,
               "monotonic time must be 64-bit");
