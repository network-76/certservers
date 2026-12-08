#define _POSIX_C_SOURCE 200809L
#include "certservers/runtime/database.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
/* 验证数据库配置装载在秘密文件缺失时失败关闭且不返回半初始化连接池。 */
int main(void)
{
    cis_config_t *config=NULL; cis_db_t *db=NULL; cis_error_t error;
    char path[]="/tmp/cis-runtime-db-XXXXXX"; int fd=mkstemp(path); FILE *file;
    cis_status_t status;
    if(fd<0)return 1;
    file=fdopen(fd,"w"); if(file==NULL){close(fd);unlink(path);return 1;}
    (void)fputs("[database]\nsocket_path = /tmp/cis-db.sock\nname = cis\nuser = cis\npassword_file = /tmp/cis-password-not-found\n",file);
    (void)fclose(file);
    if(cis_config_create(&config)!=CIS_OK||cis_config_load_file(config,path,NULL)!=CIS_OK){cis_config_destroy(config);unlink(path);return 1;}
    unlink(path); status=cis_runtime_database_open_from_config(config,&db,&error); cis_config_destroy(config);
    return status==CIS_ERR_DEPENDENCY_UNAVAILABLE&&db==NULL&&
        strcmp(error.message_key,"db.password_file.invalid")==0?0:1;
}
