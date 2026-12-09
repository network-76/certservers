/*
 * 中文模块说明：本文件实现预处理语句、参数绑定和结果集读取。
 * 绑定输入由数据库层复制；结果列视图的有效期受 fetch/reset/destroy 约束。
 */

#define _POSIX_C_SOURCE 200809L

#include "db_internal.h"
#include "certservers/platform/database/statement.h"

#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define CIS_DB_COLUMN_INITIAL_CAPACITY 4096UL

#include <mariadb/errmsg.h>

typedef struct {
    cis_db_value_type_t type;
    union { uint8_t boolean; int64_t i64; uint64_t u64; double f64; } scalar;
    void *owned;
    unsigned long length;
    my_bool is_null;
    int bound;
    MYSQL_TIME time_value;
} stmt_param_t;

typedef struct {
    MYSQL_FIELD field;
    unsigned char *buffer;
    unsigned long capacity;
    unsigned long length;
    my_bool is_null;
    my_bool error;
} stmt_column_t;

struct cis_db_stmt {
    cis_db_txn_t *txn;
    MYSQL_STMT *mysql_stmt;
    pthread_t owner;
    stmt_param_t *params;
    MYSQL_BIND *param_binds;
    size_t param_count;
    stmt_column_t *columns;
    MYSQL_BIND *column_binds;
    size_t column_count;
    int executed;
    int fetched;
    int done;
    uint64_t rows;
    uint64_t insert_id;
};

static void stmt_error(cis_error_t *e, cis_status_t code, unsigned int detail,
                       const char *key)
{
    if (e == NULL) return;
    memset(e, 0, sizeof(*e));
    e->code = code;
    e->detail_code = detail;
    (void)snprintf(e->message_key, sizeof(e->message_key), "%s", key);
}

static int stmt_owner(const cis_db_stmt_t *s)
{
    return s != NULL && pthread_equal(s->owner, pthread_self()) != 0;
}

static cis_status_t map_stmt_error(unsigned int n)
{
    switch (n) {
    case 1062U: return CIS_ERR_CONFLICT;
    case 1048U: case 1451U: case 1452U: case 3819U: return CIS_ERR_INTEGRITY;
    case 1205U: case 1213U: return CIS_ERR_INTERNAL;
    case 2006U: case 2013U: case 2055U: return CIS_ERR_DEPENDENCY_UNAVAILABLE;
    default: return CIS_ERR_INTERNAL;
    }
}

static int is_transport_error(unsigned int n)
{
    return n == 2006U || n == 2013U || n == 2055U;
}

static void clear_param(stmt_param_t *p)
{
    if (p->owned != NULL) {
        volatile unsigned char *v = (volatile unsigned char *)p->owned;
        unsigned long i;
        for (i = 0; i < p->length; ++i) v[i] = 0;
        free(p->owned);
    }
    memset(p, 0, sizeof(*p));
}

static int valid_datetime_ms(int64_t ms, MYSQL_TIME *out)
{
    int64_t sec = ms / 1000;
    int64_t rem = ms % 1000;
    time_t t;
    struct tm tmv;
    if (rem < 0) { rem += 1000; sec--; }
    t = (time_t)sec;
    if ((int64_t)t != sec || gmtime_r(&t, &tmv) == NULL ||
        tmv.tm_year + 1900 < 1000 || tmv.tm_year + 1900 > 9999) return 0;
    memset(out, 0, sizeof(*out));
    out->year = (unsigned int)(tmv.tm_year + 1900);
    out->month = (unsigned int)(tmv.tm_mon + 1);
    out->day = (unsigned int)tmv.tm_mday;
    out->hour = (unsigned int)tmv.tm_hour;
    out->minute = (unsigned int)tmv.tm_min;
    out->second = (unsigned int)tmv.tm_sec;
    out->second_part = (unsigned long)rem * 1000UL;
    out->time_type = MYSQL_TIMESTAMP_DATETIME;
    return 1;
}

static int64_t days_from_civil(int y, unsigned m, unsigned d)
{
    int era;
    unsigned yoe, doy, doe, mp;
    y -= m <= 2U;
    era = (y >= 0 ? y : y - 399) / 400;
    yoe = (unsigned)(y - era * 400);
    mp = m > 2U ? m - 3U : m + 9U;
    doy = (153U * mp + 2U) / 5U + d - 1U;
    doe = yoe * 365U + yoe / 4U - yoe / 100U + doy;
    return (int64_t)era * 146097 + (int64_t)doe - 719468;
}

static int datetime_to_ms(const char *s, unsigned long n, int64_t *out)
{
    int y, mo, d, h, mi, sec;
    int used = 0;
    unsigned ms = 0;
    int64_t days;
    if (n == 10UL) {
        if (sscanf(s, "%4d-%2d-%2d%n", &y, &mo, &d, &used) != 3 || used != 10) return 0;
        h = mi = sec = 0;
    } else if (n < 19UL || sscanf(s, "%4d-%2d-%2d %2d:%2d:%2d%n",
        &y, &mo, &d, &h, &mi, &sec, &used) != 6 || used != 19) return 0;
    if (y < 1 || mo < 1 || mo > 12 || d < 1 || h < 0 || h > 23 ||
        mi < 0 || mi > 59 || sec < 0 || sec > 59) return 0;
    {
        static const int mdays[12] = {31,28,31,30,31,30,31,31,30,31,30,31};
        int max_day = mdays[mo - 1];
        if (mo == 2 && ((y % 4 == 0 && y % 100 != 0) || y % 400 == 0)) max_day = 29;
        if (d > max_day) return 0;
    }
    if (n >= 23UL && s[19] == '.') {
        if (s[20] < '0' || s[20] > '9' || s[21] < '0' || s[21] > '9' ||
            s[22] < '0' || s[22] > '9') return 0;
        ms = (unsigned)(s[20]-'0')*100U + (unsigned)(s[21]-'0')*10U + (unsigned)(s[22]-'0');
    }
    days = days_from_civil(y, (unsigned)mo, (unsigned)d);
    *out = (((days * 24 + h) * 60 + mi) * 60 + sec) * 1000 + ms;
    return 1;
}

static int bind_one_param(stmt_param_t *p, MYSQL_BIND *b, const cis_db_value_t *v)
{
    memset(b, 0, sizeof(*b));
    p->type = v->type;
    p->is_null = 0;
    p->length = 0;
    switch (v->type) {
    case CIS_DB_VALUE_NULL:
        p->is_null = 1;
        b->buffer_type = MYSQL_TYPE_NULL;
        break;
    case CIS_DB_VALUE_BOOL:
        if (v->as.boolean > 1U) return 0;
        b->buffer_type = MYSQL_TYPE_TINY;
        p->scalar.boolean = v->as.boolean; b->buffer = &p->scalar.boolean;
        b->is_unsigned = 1;
        b->buffer_length = sizeof(v->as.boolean);
        break;
    case CIS_DB_VALUE_I64:
        b->buffer_type = MYSQL_TYPE_LONGLONG;
        p->scalar.i64 = v->as.i64; b->buffer = &p->scalar.i64;
        b->buffer_length = sizeof(v->as.i64);
        break;
    case CIS_DB_VALUE_U64:
        b->buffer_type = MYSQL_TYPE_LONGLONG;
        p->scalar.u64 = v->as.u64; b->buffer = &p->scalar.u64;
        b->is_unsigned = 1;
        b->buffer_length = sizeof(v->as.u64);
        break;
    case CIS_DB_VALUE_F64:
        if (!isfinite(v->as.f64)) return 0;
        b->buffer_type = MYSQL_TYPE_DOUBLE;
        p->scalar.f64 = v->as.f64; b->buffer = &p->scalar.f64;
        b->buffer_length = sizeof(v->as.f64);
        break;
    case CIS_DB_VALUE_TEXT:
        if (v->as.text.data == NULL && v->as.text.len != 0U) return 0;
        if (v->as.text.len > ULONG_MAX) return 0;
        p->length = (unsigned long)v->as.text.len;
        if (p->length != 0U) {
            p->owned = malloc(p->length);
            if (p->owned == NULL) return -1;
            memcpy(p->owned, v->as.text.data, p->length);
        }
        b->buffer_type = MYSQL_TYPE_STRING;
        b->buffer = p->owned != NULL ? p->owned : &p->length;
        b->buffer_length = p->length;
        b->length = &p->length;
        break;
    case CIS_DB_VALUE_BYTES:
        if (v->as.bytes.data == NULL && v->as.bytes.len != 0U) return 0;
        if (v->as.bytes.len > ULONG_MAX) return 0;
        p->length = (unsigned long)v->as.bytes.len;
        if (p->length != 0U) {
            p->owned = malloc(p->length);
            if (p->owned == NULL) return -1;
            memcpy(p->owned, v->as.bytes.data, p->length);
        }
        b->buffer_type = MYSQL_TYPE_BLOB;
        b->buffer = p->owned != NULL ? p->owned : &p->length;
        b->buffer_length = p->length;
        b->length = &p->length;
        break;
    case CIS_DB_VALUE_TIMESTAMP_UTC_MS:
        if (!valid_datetime_ms(v->as.timestamp_utc_ms, &p->time_value)) return 0;
        b->buffer_type = MYSQL_TYPE_DATETIME;
        b->buffer = &p->time_value;
        b->buffer_length = sizeof(p->time_value);
        break;
    default:
        return 0;
    }
    b->is_null = &p->is_null;
    return 1;
}

cis_status_t cis_db_stmt_prepare(cis_db_txn_t *txn, cis_str_view_t sql,
                                 cis_db_stmt_t **out, cis_error_t *e)
{
    cis_db_stmt_t *s;
    MYSQL *mysql;
    unsigned int count = 0;
    if (out != NULL) *out = NULL;
    if (txn == NULL || out == NULL || sql.data == NULL || sql.len == 0U ||
        sql.len > ULONG_MAX || txn->state != TXN_ACTIVE ||
        !pthread_equal(txn->owner, pthread_self())) {
        stmt_error(e, CIS_ERR_INVALID_ARGUMENT, 0, "db.stmt_invalid_prepare");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    mysql = cis_db_txn_mysql(txn);
    if (mysql == NULL || memchr(sql.data, '\0', sql.len) != NULL) {
        stmt_error(e, CIS_ERR_INVALID_ARGUMENT, 0, "db.stmt_invalid_sql");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    s = calloc(1U, sizeof(*s));
    if (s == NULL) {
        stmt_error(e, CIS_ERR_RESOURCE_EXHAUSTED, 0, "db.stmt_no_memory");
        return CIS_ERR_RESOURCE_EXHAUSTED;
    }
    s->mysql_stmt = mysql_stmt_init(mysql);
    if (s->mysql_stmt == NULL) {
        unsigned int n = mysql_errno(mysql);
        cis_status_t status = is_transport_error(n)
            ? cis_db_txn_handle_stmt_connection_error(txn)
            : CIS_ERR_RESOURCE_EXHAUSTED;
        free(s);
        stmt_error(e, status, n, "db.stmt_init_failed");
        return status;
    }
    if (mysql_stmt_prepare(s->mysql_stmt, sql.data, (unsigned long)sql.len) != 0) {
        unsigned int n = mysql_stmt_errno(s->mysql_stmt);
        cis_status_t status;
        mysql_stmt_close(s->mysql_stmt);
        status = is_transport_error(n)
            ? cis_db_txn_handle_stmt_connection_error(txn)
            : map_stmt_error(n);
        free(s);
        stmt_error(e, status, n, "db.stmt_prepare_failed");
        return status;
    }
    count = mysql_stmt_param_count(s->mysql_stmt);
    if (count != 0U) {
        s->params = calloc(count, sizeof(*s->params));
        s->param_binds = calloc(count, sizeof(*s->param_binds));
        if (s->params == NULL || s->param_binds == NULL) {
            mysql_stmt_close(s->mysql_stmt); free(s->params); free(s->param_binds); free(s);
            stmt_error(e, CIS_ERR_RESOURCE_EXHAUSTED, 0, "db.stmt_no_memory");
            return CIS_ERR_RESOURCE_EXHAUSTED;
        }
    }
    s->txn = txn;
    s->owner = pthread_self();
    s->param_count = count;
    txn->active_stmt_count++;
    *out = s;
    stmt_error(e, CIS_OK, 0, "ok");
    return CIS_OK;
}

cis_status_t cis_db_stmt_bind(cis_db_stmt_t *s, size_t i,
                              const cis_db_value_t *v, cis_error_t *e)
{
    int rc;
    if (!stmt_owner(s) || s->txn->state != TXN_ACTIVE || s->executed || v == NULL || i >= s->param_count) {
        stmt_error(e, CIS_ERR_INVALID_ARGUMENT, 0, "db.stmt_invalid_bind");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    clear_param(&s->params[i]);
    rc = bind_one_param(&s->params[i], &s->param_binds[i], v);
    if (rc <= 0) {
        clear_param(&s->params[i]);
        stmt_error(e, rc == 0 ? CIS_ERR_INVALID_ARGUMENT : CIS_ERR_RESOURCE_EXHAUSTED,
                   0, "db.stmt_bind_value_invalid");
        return rc == 0 ? CIS_ERR_INVALID_ARGUMENT : CIS_ERR_RESOURCE_EXHAUSTED;
    }
    s->params[i].bound = 1;
    stmt_error(e, CIS_OK, 0, "ok");
    return CIS_OK;
}

static void free_columns(cis_db_stmt_t *s)
{
    size_t i;
    for (i = 0; i < s->column_count; ++i) free(s->columns[i].buffer);
    free(s->columns);
    free(s->column_binds);
    s->column_binds = NULL;
    s->columns = NULL;
    s->column_count = 0;
}

cis_status_t cis_db_stmt_execute(cis_db_stmt_t *s, cis_error_t *e)
{
    MYSQL_RES *meta;
    MYSQL_FIELD *fields;
    unsigned long i;
    if (!stmt_owner(s) || s->txn->state != TXN_ACTIVE || s->executed) {
        stmt_error(e, CIS_ERR_INVALID_STATE, 0, "db.stmt_invalid_execute");
        return CIS_ERR_INVALID_STATE;
    }
    if (s->param_count != 0U) {
        for (i = 0; i < s->param_count; ++i) {
            /* An unbound slot has no valid buffer type. */
            if (s->params[i].bound == 0) {
                stmt_error(e, CIS_ERR_INVALID_STATE, i, "db.stmt_parameter_unbound");
                return CIS_ERR_INVALID_STATE;
            }
        }
        if (mysql_stmt_bind_param(s->mysql_stmt, s->param_binds) != 0) {
            unsigned int n = mysql_stmt_errno(s->mysql_stmt);
            stmt_error(e, map_stmt_error(n), n, "db.stmt_bind_failed");
            return map_stmt_error(n);
        }
    }
    if (mysql_stmt_execute(s->mysql_stmt) != 0) {
        unsigned int n = mysql_stmt_errno(s->mysql_stmt);
        cis_status_t status = is_transport_error(n)
            ? cis_db_txn_handle_stmt_connection_error(s->txn)
            : ((n == 1205U || n == 1213U)
                ? cis_db_txn_handle_stmt_error(s->txn, n)
                : map_stmt_error(n));
        stmt_error(e, status, n, "db.stmt_execute_failed");
        return status;
    }
    { my_ulonglong affected = mysql_stmt_affected_rows(s->mysql_stmt); s->rows = affected == (my_ulonglong)-1 ? 0U : (uint64_t)affected; }
    s->insert_id = (uint64_t)mysql_stmt_insert_id(s->mysql_stmt);
    meta = mysql_stmt_result_metadata(s->mysql_stmt);
    if (meta != NULL) {
        s->column_count = mysql_num_fields(meta);
        fields = mysql_fetch_fields(meta);
        if (s->column_count != 0U) {
            s->columns = calloc(s->column_count, sizeof(*s->columns));
            s->column_binds = calloc(s->column_count, sizeof(*s->column_binds));
            if (s->columns == NULL || s->column_binds == NULL) {
                mysql_free_result(meta);
                free_columns(s);
                stmt_error(e, CIS_ERR_RESOURCE_EXHAUSTED, 0, "db.stmt_no_memory");
                return CIS_ERR_RESOURCE_EXHAUSTED;
            }
            for (i = 0; i < s->column_count; ++i) {
                s->columns[i].capacity = CIS_DB_COLUMN_INITIAL_CAPACITY;
                s->columns[i].buffer = malloc(s->columns[i].capacity);
                if (s->columns[i].buffer == NULL) {
                    mysql_free_result(meta);
                    free_columns(s);
                    stmt_error(e, CIS_ERR_RESOURCE_EXHAUSTED, 0, "db.stmt_no_memory");
                    return CIS_ERR_RESOURCE_EXHAUSTED;
                }
                s->columns[i].field = fields[i];
                memset(&s->column_binds[i], 0, sizeof(MYSQL_BIND));
                s->column_binds[i].buffer_type = MYSQL_TYPE_STRING;
                s->column_binds[i].buffer = s->columns[i].buffer;
                s->column_binds[i].buffer_length = s->columns[i].capacity;
                s->column_binds[i].length = &s->columns[i].length;
                s->column_binds[i].is_null = &s->columns[i].is_null;
                s->column_binds[i].error = &s->columns[i].error;
            }
            if (mysql_stmt_bind_result(s->mysql_stmt, s->column_binds) != 0) {
                unsigned int n = mysql_stmt_errno(s->mysql_stmt);
                mysql_free_result(meta);
                free_columns(s);
                stmt_error(e, map_stmt_error(n), n, "db.stmt_bind_result_failed");
                return map_stmt_error(n);
            }
        }
        mysql_free_result(meta);
    }
    s->executed = 1;
    stmt_error(e, CIS_OK, 0, "ok");
    return CIS_OK;
}

cis_status_t cis_db_stmt_fetch(cis_db_stmt_t *s, cis_db_fetch_result_t *out,
                               cis_error_t *e)
{
    int rc;
    size_t i;
    if (!stmt_owner(s) || s->txn->state != TXN_ACTIVE || out == NULL || !s->executed) {
        stmt_error(e, CIS_ERR_INVALID_STATE, 0, "db.stmt_invalid_fetch");
        return CIS_ERR_INVALID_STATE;
    }
    if (s->done) { *out = CIS_DB_FETCH_DONE; stmt_error(e, CIS_OK, 0, "ok"); return CIS_OK; }
    s->fetched = 0;
    if (s->column_count == 0U) {
        s->done = 1; *out = CIS_DB_FETCH_DONE; stmt_error(e,CIS_OK,0,"ok"); return CIS_OK;
    }
    rc = mysql_stmt_fetch(s->mysql_stmt);
    if (rc == MYSQL_NO_DATA) {
        s->done = 1; *out = CIS_DB_FETCH_DONE; stmt_error(e,CIS_OK,0,"ok"); return CIS_OK;
    }
    if (rc != 0 && rc != MYSQL_DATA_TRUNCATED) {
        unsigned int n = mysql_stmt_errno(s->mysql_stmt);
        cis_status_t status = is_transport_error(n)
            ? cis_db_txn_handle_stmt_connection_error(s->txn)
            : ((n == 1205U || n == 1213U)
                ? cis_db_txn_handle_stmt_error(s->txn, n)
                : map_stmt_error(n));
        stmt_error(e, status, n, "db.stmt_fetch_failed");
        return status;
    }
    for (i = 0; i < s->column_count; ++i) {
        stmt_column_t *c = &s->columns[i];
        if (c->is_null) continue;
        if (c->error || c->length >= c->capacity) {
            unsigned long need = c->length;
            unsigned char *b;
            if (need == ULONG_MAX) { stmt_error(e,CIS_ERR_RESOURCE_EXHAUSTED,0,"db.stmt_column_too_large"); return CIS_ERR_RESOURCE_EXHAUSTED; }
            b = realloc(c->buffer, (size_t)need + 1U);
            if (b == NULL) { stmt_error(e,CIS_ERR_RESOURCE_EXHAUSTED,0,"db.stmt_no_memory"); return CIS_ERR_RESOURCE_EXHAUSTED; }
            c->buffer = b; c->capacity = need + 1UL;
            s->column_binds[i].buffer = c->buffer; s->column_binds[i].buffer_length = c->capacity;
            if (mysql_stmt_fetch_column(s->mysql_stmt, &s->column_binds[i], (unsigned int)i, 0UL) != 0) {
                unsigned int n = mysql_stmt_errno(s->mysql_stmt);
                stmt_error(e, map_stmt_error(n), n, "db.stmt_fetch_column_failed");
                return map_stmt_error(n);
            }
        }
    }
    for (i = 0; i < s->column_count; ++i) if (!s->columns[i].is_null && s->columns[i].length < s->columns[i].capacity) s->columns[i].buffer[s->columns[i].length] = 0;
    s->fetched = 1;
    *out = CIS_DB_FETCH_ROW;
    stmt_error(e,CIS_OK,0,"ok");
    return CIS_OK;
}

cis_status_t cis_db_stmt_column(cis_db_stmt_t *s, size_t i,
                                cis_db_value_t *out, cis_error_t *e)
{
    stmt_column_t *c;
    MYSQL_FIELD *f;
    char *end = NULL;
    if (!stmt_owner(s) || out == NULL || !s->fetched || i >= s->column_count) {
        stmt_error(e,CIS_ERR_INVALID_ARGUMENT,0,"db.stmt_invalid_column");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    memset(out,0,sizeof(*out));
    c=&s->columns[i]; f=&c->field;
    if(c->is_null){out->type=CIS_DB_VALUE_NULL;stmt_error(e,CIS_OK,0,"ok");return CIS_OK;}
    if (f->type == MYSQL_TYPE_BIT ||
        (f->charsetnr == 63U &&
         (f->type == MYSQL_TYPE_TINY_BLOB || f->type == MYSQL_TYPE_MEDIUM_BLOB ||
          f->type == MYSQL_TYPE_LONG_BLOB || f->type == MYSQL_TYPE_BLOB ||
          f->type == MYSQL_TYPE_STRING || f->type == MYSQL_TYPE_VAR_STRING ||
          f->type == MYSQL_TYPE_VARCHAR || f->type == MYSQL_TYPE_ENUM ||
          f->type == MYSQL_TYPE_SET))) {
        out->type=CIS_DB_VALUE_BYTES; out->as.bytes.data=c->buffer; out->as.bytes.len=c->length;
    } else if (f->type == MYSQL_TYPE_TINY || f->type == MYSQL_TYPE_SHORT ||
        f->type == MYSQL_TYPE_LONG || f->type == MYSQL_TYPE_INT24 ||
        f->type == MYSQL_TYPE_LONGLONG) {
        if ((f->flags & UNSIGNED_FLAG) != 0U) {
            out->type=CIS_DB_VALUE_U64; out->as.u64=strtoull((char*)c->buffer,&end,10);
        } else {
            out->type=CIS_DB_VALUE_I64; out->as.i64=strtoll((char*)c->buffer,&end,10);
        }
        if(end==(char*)c->buffer || (unsigned long)(end-(char*)c->buffer)!=c->length){stmt_error(e,CIS_ERR_INTEGRITY,0,"db.stmt_numeric_conversion");return CIS_ERR_INTEGRITY;}
    } else if (f->type == MYSQL_TYPE_FLOAT || f->type == MYSQL_TYPE_DOUBLE) {
        out->type=CIS_DB_VALUE_F64; out->as.f64=strtod((char*)c->buffer,&end);
        if(end==(char*)c->buffer || (unsigned long)(end-(char*)c->buffer)!=c->length || !isfinite(out->as.f64)){stmt_error(e,CIS_ERR_INTEGRITY,0,"db.stmt_float_conversion");return CIS_ERR_INTEGRITY;}
    } else if (f->type == MYSQL_TYPE_DATETIME || f->type == MYSQL_TYPE_TIMESTAMP || f->type == MYSQL_TYPE_DATE) {
        int64_t ms;
        if(!datetime_to_ms((char*)c->buffer,c->length,&ms)){stmt_error(e,CIS_ERR_INTEGRITY,0,"db.stmt_datetime_conversion");return CIS_ERR_INTEGRITY;}
        out->type=CIS_DB_VALUE_TIMESTAMP_UTC_MS;out->as.timestamp_utc_ms=ms;
    } else {
        out->type=CIS_DB_VALUE_TEXT;out->as.text.data=(char*)c->buffer;out->as.text.len=c->length;
    }
    stmt_error(e,CIS_OK,0,"ok");
    return CIS_OK;
}

cis_status_t cis_db_stmt_rows_affected(cis_db_stmt_t *s,uint64_t *out,cis_error_t *e)
{
    if(!stmt_owner(s)||out==NULL||!s->executed){stmt_error(e,CIS_ERR_INVALID_STATE,0,"db.stmt_rows_unavailable");return CIS_ERR_INVALID_STATE;}
    *out=s->rows;stmt_error(e,CIS_OK,0,"ok");return CIS_OK;
}

cis_status_t cis_db_stmt_last_insert_id(cis_db_stmt_t *s,uint64_t *out,cis_error_t *e)
{
    if(!stmt_owner(s)||out==NULL||!s->executed){stmt_error(e,CIS_ERR_INVALID_STATE,0,"db.stmt_id_unavailable");return CIS_ERR_INVALID_STATE;}
    *out=s->insert_id;stmt_error(e,CIS_OK,0,"ok");return CIS_OK;
}

cis_status_t cis_db_stmt_reset(cis_db_stmt_t *s,cis_error_t *e)
{
    size_t i;
    if(!stmt_owner(s) || s->txn->state != TXN_ACTIVE){stmt_error(e,CIS_ERR_INVALID_STATE,0,"db.stmt_wrong_owner_or_inactive_txn");return CIS_ERR_INVALID_STATE;}
    if(mysql_stmt_reset(s->mysql_stmt)!=0){unsigned int n=mysql_stmt_errno(s->mysql_stmt);stmt_error(e,map_stmt_error(n),n,"db.stmt_reset_failed");return map_stmt_error(n);}
    for(i=0;i<s->param_count;i++)clear_param(&s->params[i]);
    free_columns(s);
    s->executed=0;s->fetched=0;s->done=0;s->rows=0;s->insert_id=0;
    stmt_error(e,CIS_OK,0,"ok");return CIS_OK;
}

void cis_db_stmt_destroy(cis_db_stmt_t *s)
{
    size_t i;
    if(s==NULL||!stmt_owner(s))return;
    for(i=0;i<s->param_count;i++)clear_param(&s->params[i]);
    free(s->params);free(s->param_binds);free_columns(s);
    if(s->mysql_stmt!=NULL)mysql_stmt_close(s->mysql_stmt);
    if(s->txn!=NULL)cis_db_txn_statement_closed(s->txn);
    free(s);
}
