/**\file    dnsbl.h
 * \ingroup DNSBL
 */
#pragma once

#include "wsock_defs.h"

void DNSBL_init (void);
void DNSBL_exit (void);
bool DNSBL_check_ipv4 (const IN_ADDR *ip4, const char **sbl_ref);
bool DNSBL_check_ipv6 (const IN6_ADDR *ip6, const char **sbl_ref);
int  DNSBL_update_files (bool force_update);
