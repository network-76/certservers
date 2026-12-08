#include "certservers/common/status.h"

_Static_assert(sizeof(cis_status_t) == 4U, "cis_status_t must be 32-bit");
_Static_assert(CIS_OK == 0, "CIS_OK must remain zero");
_Static_assert(CIS_ERR_OUTCOME_UNKNOWN == 14, "unknown outcome code must remain stable");
