#include "certservers/db/migration.h"

_Static_assert(sizeof(uint64_t) == 8U, "schema migration version must be 64-bit");
