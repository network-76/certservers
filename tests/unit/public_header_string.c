#include "certservers/common/string.h"

_Static_assert(sizeof(((cis_str_view_t *)0)->len) == sizeof(size_t),
               "string view length must use size_t");
