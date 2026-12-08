#include "certservers/db/statement.h"

_Static_assert(CIS_DB_VALUE_NULL == 0, "NULL binding type must remain zero");
_Static_assert(sizeof(cis_db_fetch_result_t) >= sizeof(int),
               "fetch result enum must be usable as an int");
