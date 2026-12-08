#include "certservers/repository/audit.h"

_Static_assert(CIS_AUDIT_ACTOR_USER == 1, "audit actor values are stable");
_Static_assert(CIS_AUDIT_METADATA_MAX == 16384U, "audit metadata limit is part of the API contract");
