#include "certservers/common/types.h"

_Static_assert(sizeof(cis_id_t) == 8U, "cis_id_t must be 64-bit");
_Static_assert(sizeof(cis_version_t) == 8U, "cis_version_t must be 64-bit");
_Static_assert(sizeof(cis_timestamp_t) == 8U, "cis_timestamp_t must be 64-bit");
