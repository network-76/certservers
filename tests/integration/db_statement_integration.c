#define _POSIX_C_SOURCE 200809L
#include "certservers/db/statement.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static cis_str_view_t view_of(const char *s){cis_str_view_t v;v.data=s;v.len=strlen(s);return v;}
static int fail(const char *w,const cis_error_t *e){fprintf(stderr,"%s failed: status=%d key=%s detail=%u\n",w,e?e->code:-1,e?e->message_key:"none",e?e->detail_code:0U);return 1;}
int main(void){
 const char *sock=getenv("CIS_TEST_DB_SOCKET"),*dbn=getenv("CIS_TEST_DB_NAME"),*usr=getenv("CIS_TEST_DB_USER"),*pwd=getenv("CIS_TEST_DB_PASSWORD");
 static const unsigned char expected_blob[]={0x00U,0x01U,0xffU,0x00U};
 unsigned char blob[]={0x00U,0x01U,0xffU,0x00U};
 char text_input[]="CIS statement";
 cis_db_config_t cfg;cis_db_t *db=NULL;cis_db_txn_t *txn=NULL;cis_db_stmt_t *stmt=NULL;cis_db_txn_options_t opts={0U};
 cis_db_value_t v;cis_db_fetch_result_t fetched;cis_error_t error;uint64_t rows=99U,id=99U;int rc=1;
 if(!sock||!dbn||!usr||!pwd)return 2;
 memset(&cfg,0,sizeof(cfg));cfg.endpoint_type=CIS_DB_ENDPOINT_UNIX_SOCKET;cfg.endpoint=view_of(sock);cfg.database=view_of(dbn);cfg.username=view_of(usr);cfg.password=view_of(pwd);cfg.pool_min=1U;cfg.pool_max=2U;cfg.connect_timeout_ms=3000U;cfg.read_timeout_ms=3000U;cfg.write_timeout_ms=3000U;
 if(cis_db_open(&cfg,&db,&error)!=CIS_OK)return fail("open",&error);
 if(cis_db_txn_begin(db,&opts,&txn,&error)!=CIS_OK){fail("begin",&error);goto done;}
 {const char *sql="SELECT CAST(? AS SIGNED), CAST(? AS UNSIGNED), CAST(? AS CHAR), CAST(? AS BINARY), CAST(? AS DATETIME(3)), CAST(? AS DOUBLE), CAST(? AS UNSIGNED), CAST(? AS CHAR), CAST(REPEAT('z', 16384) AS CHAR CHARACTER SET utf8mb4), CAST('' AS CHAR)";
  if(cis_db_stmt_prepare(txn,view_of(sql),&stmt,&error)!=CIS_OK){fail("prepare",&error);goto done;}}
 if(cis_db_txn_commit(txn,&error)!=CIS_ERR_INVALID_STATE){fputs("transaction committed with live statement\n",stderr);goto done;}
 memset(&v,0,sizeof(v));v.type=CIS_DB_VALUE_I64;v.as.i64=INT64_C(-9223372036854775807);if(cis_db_stmt_bind(stmt,0,&v,&error)!=CIS_OK){fail("bind i64",&error);goto done;}
 memset(&v,0,sizeof(v));v.type=CIS_DB_VALUE_U64;v.as.u64=UINT64_MAX;if(cis_db_stmt_bind(stmt,1,&v,&error)!=CIS_OK){fail("bind u64",&error);goto done;}
 memset(&v,0,sizeof(v));v.type=CIS_DB_VALUE_TEXT;v.as.text=view_of(text_input);if(cis_db_stmt_bind(stmt,2,&v,&error)!=CIS_OK){fail("bind text",&error);goto done;}memset(text_input,'X',strlen(text_input));
 memset(&v,0,sizeof(v));v.type=CIS_DB_VALUE_BYTES;v.as.bytes.data=blob;v.as.bytes.len=sizeof(blob);if(cis_db_stmt_bind(stmt,3,&v,&error)!=CIS_OK){fail("bind bytes",&error);goto done;}memset(blob,0x11,sizeof(blob));
 memset(&v,0,sizeof(v));v.type=CIS_DB_VALUE_TIMESTAMP_UTC_MS;v.as.timestamp_utc_ms=INT64_C(1700000000123);if(cis_db_stmt_bind(stmt,4,&v,&error)!=CIS_OK){fail("bind timestamp",&error);goto done;}
 memset(&v,0,sizeof(v));v.type=CIS_DB_VALUE_F64;v.as.f64=3.125;if(cis_db_stmt_bind(stmt,5,&v,&error)!=CIS_OK){fail("bind f64",&error);goto done;}
 memset(&v,0,sizeof(v));v.type=CIS_DB_VALUE_BOOL;v.as.boolean=1U;if(cis_db_stmt_bind(stmt,6,&v,&error)!=CIS_OK){fail("bind bool",&error);goto done;}
 memset(&v,0,sizeof(v));v.type=CIS_DB_VALUE_NULL;if(cis_db_stmt_bind(stmt,7,&v,&error)!=CIS_OK){fail("bind null",&error);goto done;}
 if(cis_db_stmt_bind(stmt,8,&v,&error)!=CIS_ERR_INVALID_ARGUMENT){fputs("parameter index boundary was not enforced\n",stderr);goto done;}
 if(cis_db_stmt_execute(stmt,&error)!=CIS_OK){fail("execute",&error);goto done;}
 if(cis_db_stmt_rows_affected(stmt,&rows,&error)!=CIS_OK||cis_db_stmt_last_insert_id(stmt,&id,&error)!=CIS_OK||rows!=0U||id!=0U){fail("statement metadata",&error);goto done;}
 if(cis_db_stmt_fetch(stmt,&fetched,&error)!=CIS_OK||fetched!=CIS_DB_FETCH_ROW){fail("fetch row",&error);goto done;}
 {cis_status_t st=cis_db_stmt_column(stmt,0,&v,&error);if(st!=CIS_OK||v.type!=CIS_DB_VALUE_I64||v.as.i64!=INT64_C(-9223372036854775807)){fprintf(stderr,"signed integer mismatch: status=%d type=%d value=%" PRId64 " key=%s\n",st,(int)v.type,v.type==CIS_DB_VALUE_I64?v.as.i64:0,error.message_key);goto done;}}
 if(cis_db_stmt_column(stmt,1,&v,&error)!=CIS_OK||v.type!=CIS_DB_VALUE_U64||v.as.u64!=UINT64_MAX){fputs("unsigned integer mismatch\n",stderr);goto done;}
 if(cis_db_stmt_column(stmt,2,&v,&error)!=CIS_OK||v.type!=CIS_DB_VALUE_TEXT||v.as.text.len!=13U||memcmp(v.as.text.data,"CIS statement",13U)!=0){fputs("text copy mismatch\n",stderr);goto done;}
 if(cis_db_stmt_column(stmt,3,&v,&error)!=CIS_OK||v.type!=CIS_DB_VALUE_BYTES||v.as.bytes.len!=sizeof(expected_blob)||memcmp(v.as.bytes.data,expected_blob,sizeof(expected_blob))!=0){fputs("binary copy mismatch\n",stderr);goto done;}
 if(cis_db_stmt_column(stmt,4,&v,&error)!=CIS_OK||v.type!=CIS_DB_VALUE_TIMESTAMP_UTC_MS||v.as.timestamp_utc_ms!=INT64_C(1700000000123)){fputs("timestamp mismatch\n",stderr);goto done;}
 if(cis_db_stmt_column(stmt,5,&v,&error)!=CIS_OK||v.type!=CIS_DB_VALUE_F64||v.as.f64!=3.125){fputs("float mismatch\n",stderr);goto done;}
 if(cis_db_stmt_column(stmt,6,&v,&error)!=CIS_OK||v.type!=CIS_DB_VALUE_U64||v.as.u64!=1U){fputs("bool mismatch\n",stderr);goto done;}
 if(cis_db_stmt_column(stmt,7,&v,&error)!=CIS_OK||v.type!=CIS_DB_VALUE_NULL){fputs("NULL mismatch\n",stderr);goto done;}
 {cis_status_t st=cis_db_stmt_column(stmt,8,&v,&error);if(st!=CIS_OK||v.type!=CIS_DB_VALUE_TEXT||v.as.text.len!=16384U||v.as.text.data[16383]!='z'){fprintf(stderr,"long text mismatch status=%d type=%d len=%zu key=%s\n",st,(int)v.type,v.type==CIS_DB_VALUE_TEXT?v.as.text.len:0U,error.message_key);goto done;}}
 if(cis_db_stmt_column(stmt,9,&v,&error)!=CIS_OK||v.type!=CIS_DB_VALUE_TEXT||v.as.text.len!=0U){fputs("empty text mismatch\n",stderr);goto done;}
 if(cis_db_stmt_fetch(stmt,&fetched,&error)!=CIS_OK||fetched!=CIS_DB_FETCH_DONE){fail("fetch done",&error);goto done;}
 if(cis_db_stmt_reset(stmt,&error)!=CIS_OK){fail("reset",&error);goto done;}
 memset(&v,0,sizeof(v));v.type=CIS_DB_VALUE_TEXT;v.as.text=view_of("reset-ok");if(cis_db_stmt_bind(stmt,2,&v,&error)!=CIS_OK){fail("rebind",&error);goto done;}
 if(cis_db_stmt_execute(stmt,&error)!=CIS_ERR_INVALID_STATE){fputs("unbound parameter accepted\n",stderr);goto done;}
 rc=0;
done:
 if(stmt)cis_db_stmt_destroy(stmt);
 if(txn){(void)cis_db_txn_rollback(txn,NULL);cis_db_txn_destroy(txn);}
 if(db){(void)cis_db_close(db,3000U,NULL);cis_db_destroy(db);}
 if(!rc) puts("MariaDB prepared statement integration: OK");
 return rc;
}
