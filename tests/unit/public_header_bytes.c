#include "certservers/common/bytes.h"

_Static_assert(sizeof(((cis_bytes_view_t *)0)->len) == sizeof(size_t),
               "bytes view length must use size_t");
