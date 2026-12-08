#include "certservers/common/status.h"

_Static_assert(sizeof(cis_status_t) == 4U, "cis_status_t must be 32-bit");
_Static_assert(CIS_OK == 0, "CIS_OK must remain zero");
