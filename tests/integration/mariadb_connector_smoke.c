#include <mariadb/mysql.h>

#include <stdio.h>

int main(void)
{
    MYSQL *mysql = mysql_init(NULL);

    if (mysql == NULL) {
        fputs("mysql_init failed\n", stderr);
        return 1;
    }

    mysql_close(mysql);

    if (mysql_get_client_version() == 0UL) {
        fputs("invalid MariaDB Connector/C client version\n", stderr);
        return 1;
    }

    puts("MariaDB Connector/C client initialization: OK");
    return 0;
}
