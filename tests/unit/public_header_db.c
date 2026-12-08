#include "certservers/db/db.h"

_Static_assert(sizeof(((cis_db_config_t *)0)->port) == 2U,
               "database TCP port must be 16-bit");
