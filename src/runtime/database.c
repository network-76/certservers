#define _POSIX_C_SOURCE 200809L
#include "certservers/runtime/database.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#define CIS_DB_SECRET_MAX 4096U
/* 设置运行时数据库错误，避免在错误信息中包含连接密码。 */
static void cis_runtime_db_error(cis_error_t *error,cis_status_t status,const char *key)
{
    if(error==NULL)return;
    memset(error,0,sizeof(*error)); error->code=status;
    (void)snprintf(error->message_key,sizeof(error->message_key),"%s",key);
}
/* 解析严格的十进制无符号配置值并检查上下限。 */
static int cis_runtime_db_number(const char *text,uint32_t minimum,uint32_t maximum,uint32_t *out)
{
    unsigned long value; char *end=NULL;
    if(text==NULL||*text=='\0'||*text=='-')return 0;
    errno=0; value=strtoul(text,&end,10);
    if(errno!=0||end==text||*end!='\0'||value<minimum||value>maximum)return 0;
    *out=(uint32_t)value; return 1;
}
/* 读取受保护的数据库密码文件，并验证文件类型、属主、权限和长度。 */
static cis_status_t cis_runtime_db_read_secret(const char *path,char **out_secret,size_t *out_length)
{
    int fd=-1; struct stat info; char *buffer=NULL; size_t used=0U;
    cis_status_t status=CIS_ERR_PERMISSION_DENIED;
    if(out_secret!=NULL)*out_secret=NULL;
    if(out_length!=NULL)*out_length=0U;
    if(path==NULL||path[0]!='/'||out_secret==NULL||out_length==NULL)return CIS_ERR_INVALID_ARGUMENT;
    fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if(fd<0)return CIS_ERR_DEPENDENCY_UNAVAILABLE;
    if(fstat(fd,&info)!=0||!S_ISREG(info.st_mode)||
       (info.st_uid!=0U&&info.st_uid!=geteuid())||
       (info.st_mode&(S_IWGRP|S_IWOTH|S_IROTH))!=0)goto cleanup;
    buffer=(char *)calloc(CIS_DB_SECRET_MAX+1U,1U);
    if(buffer==NULL){status=CIS_ERR_RESOURCE_EXHAUSTED;goto cleanup;}
    while(used<CIS_DB_SECRET_MAX){
        ssize_t count=read(fd,buffer+used,CIS_DB_SECRET_MAX-used);
        if(count<0&&errno==EINTR)continue;
        if(count<0){status=CIS_ERR_DEPENDENCY_UNAVAILABLE;goto cleanup;}
        if(count==0)break;
        used+=(size_t)count;
    }
    if(used==CIS_DB_SECRET_MAX){
        char extra; ssize_t count;
        do{count=read(fd,&extra,1U);}while(count<0&&errno==EINTR);
        if(count!=0){status=CIS_ERR_INVALID_ARGUMENT;goto cleanup;}
    }
    while(used>0U&&(buffer[used-1U]=='\n'||buffer[used-1U]=='\r'))buffer[--used]='\0';
    if(memchr(buffer,'\0',used)!=NULL||used==0U){status=CIS_ERR_INVALID_ARGUMENT;goto cleanup;}
    *out_secret=buffer; *out_length=used; buffer=NULL; status=CIS_OK;
cleanup:
    if(buffer!=NULL){
        volatile char *p=(volatile char *)buffer; size_t i;
        for(i=0U;i<CIS_DB_SECRET_MAX+1U;++i)p[i]=0;
        free(buffer);
    }
    if(fd>=0)(void)close(fd);
    return status;
}
/* 清理临时密码副本，确保不随普通 free 留在堆内存中。 */
static void cis_runtime_db_wipe(char *secret,size_t length)
{
    volatile char *p=(volatile char *)secret; size_t i;
    if(secret==NULL)return;
    for(i=0U;i<length;++i)p[i]=0;
    free(secret);
}
/* 从 [database] 配置创建 MariaDB Unix Socket 连接池。 */
cis_status_t cis_runtime_database_open_from_config(const cis_config_t *config,cis_db_t **out_db,cis_error_t *out_error)
{
    const char *socket_path,*database,*username,*password_file,*value;
    char *password=NULL; size_t password_length=0U;
    uint32_t pool_min=1U,pool_max=16U,connect_timeout=3000U,read_timeout=5000U,write_timeout=5000U;
    cis_db_config_t db_config; cis_status_t status;
    if(out_db!=NULL)*out_db=NULL;
    if(config==NULL||out_db==NULL){cis_runtime_db_error(out_error,CIS_ERR_INVALID_ARGUMENT,"db.config.invalid");return CIS_ERR_INVALID_ARGUMENT;}
    socket_path=cis_config_get(config,"database","socket_path");
    database=cis_config_get(config,"database","name");
    username=cis_config_get(config,"database","user");
    password_file=cis_config_get(config,"database","password_file");
    value=cis_config_get(config,"database","pool_min");
    if(value!=NULL&&!cis_runtime_db_number(value,1U,64U,&pool_min))goto invalid_config;
    value=cis_config_get(config,"database","pool_max");
    if(value!=NULL&&!cis_runtime_db_number(value,1U,128U,&pool_max))goto invalid_config;
    value=cis_config_get(config,"database","connect_timeout_ms");
    if(value!=NULL&&!cis_runtime_db_number(value,100U,60000U,&connect_timeout))goto invalid_config;
    value=cis_config_get(config,"database","read_timeout_ms");
    if(value!=NULL&&!cis_runtime_db_number(value,100U,120000U,&read_timeout))goto invalid_config;
    value=cis_config_get(config,"database","write_timeout_ms");
    if(value!=NULL&&!cis_runtime_db_number(value,100U,120000U,&write_timeout))goto invalid_config;
    if(socket_path==NULL||socket_path[0]!='/'||database==NULL||*database=='\0'||
       username==NULL||*username=='\0'||password_file==NULL||pool_min>pool_max)goto invalid_config;
    status=cis_runtime_db_read_secret(password_file,&password,&password_length);
    if(status!=CIS_OK){cis_runtime_db_error(out_error,status,"db.password_file.invalid");return status;}
    memset(&db_config,0,sizeof(db_config));
    db_config.endpoint_type=CIS_DB_ENDPOINT_UNIX_SOCKET;
    db_config.endpoint.data=socket_path; db_config.endpoint.len=strlen(socket_path);
    db_config.database.data=database; db_config.database.len=strlen(database);
    db_config.username.data=username; db_config.username.len=strlen(username);
    db_config.password.data=password; db_config.password.len=password_length;
    db_config.pool_min=pool_min; db_config.pool_max=pool_max;
    db_config.connect_timeout_ms=connect_timeout; db_config.read_timeout_ms=read_timeout;
    db_config.write_timeout_ms=write_timeout;
    status=cis_db_open(&db_config,out_db,out_error);
    cis_runtime_db_wipe(password,password_length);
    if(status!=CIS_OK&&out_error!=NULL&&out_error->message_key[0]=='\0')
        cis_runtime_db_error(out_error,status,"db.open.failed");
    return status;
invalid_config:
    cis_runtime_db_error(out_error,CIS_ERR_INVALID_ARGUMENT,"db.config.invalid");
    return CIS_ERR_INVALID_ARGUMENT;
}
/* 等待连接池中的活动事务结束并释放连接池；关闭失败时保留对象。 */
cis_status_t cis_runtime_database_close(cis_db_t *db,uint32_t timeout_ms,cis_error_t *out_error)
{
    cis_status_t status;
    if(db==NULL){cis_runtime_db_error(out_error,CIS_ERR_INVALID_ARGUMENT,"db.handle.invalid");return CIS_ERR_INVALID_ARGUMENT;}
    status=cis_db_close(db,timeout_ms,out_error);
    if(status==CIS_OK)cis_db_destroy(db);
    return status;
}
