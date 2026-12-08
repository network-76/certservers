#include "certservers/common/id.h"

_Static_assert(sizeof(cis_uuid_t) == 16U, "UUID must be 128-bit");
_Static_assert(sizeof(cis_key_id_t) == 16U, "KEY-ID must be 128-bit");
