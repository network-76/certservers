/* 中文接口：证书公开 DER 文件存储；文件系统适配器不接触私钥材料。 */
#ifndef CERTSERVERS_MODULES_CERTIFICATE_PORTS_CERTIFICATE_FILE_STORAGE_H
#define CERTSERVERS_MODULES_CERTIFICATE_PORTS_CERTIFICATE_FILE_STORAGE_H
#include "certservers/common/bytes.h"
#include "certservers/common/error.h"
#include "certservers/common/string.h"
#ifdef __cplusplus
extern "C" {
#endif
typedef struct { const char *directory; } cis_certificate_file_storage_context_t;
/* 直接适配签发应用服务的证书存储回调。 */
cis_status_t cis_certificate_file_storage_store_callback(
    void *context, cis_str_view_t certificate_id,
    cis_bytes_view_t der, cis_error_t *error);
/* 直接适配签发应用服务的文件清理回调。 */
cis_status_t cis_certificate_file_storage_remove_callback(
    void *context, cis_str_view_t certificate_id, cis_error_t *error);
/* 在预先创建且权限为 0700 的目录中原子保存 <UUID>.der，重复写入仅接受完全相同内容。 */
cis_status_t cis_certificate_file_store(const char *directory,
    const char *certificate_id, cis_bytes_view_t der, cis_error_t *error);
/* 删除指定证书文件；不存在视为幂等成功，不跟随符号链接。 */
cis_status_t cis_certificate_file_remove(const char *directory,
    const char *certificate_id, cis_error_t *error);
/* 以 O_NOFOLLOW 打开常规文件并读取 DER；输出缓冲区由调用方提供。 */
cis_status_t cis_certificate_file_load(const char *directory,
    const char *certificate_id, cis_mut_bytes_t *der, cis_error_t *error);
#ifdef __cplusplus
}
#endif
#endif
