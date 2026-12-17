/**\file    asn.h
 * \ingroup ASN
 */
#pragma once

typedef struct IANA_record IANA_record;   /* In 'iana.h' */

typedef int (*str_put_func) (const char *str);

void ASN_init   (void);
void ASN_exit   (void);
void ASN_report (void);
void ASN_print  (const char *intro, const IANA_record *iana, const IN_ADDR *ip4, const IN6_ADDR *ip6);
int  ASN_libloc_print (const char *intro, const IN_ADDR *ip4, const IN6_ADDR *ip6, str_put_func func);
void ASN_update_file  (const char *db_file, bool force_update);

