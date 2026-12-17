/**\file    inet_util.h
 * \ingroup inet_util
 */
#pragma once

int         INET_util_addr_is_zero (const IN_ADDR *ip4, const IN6_ADDR *ip6);
int         INET_util_addr_is_multicast (const IN_ADDR *ip4, const IN6_ADDR *ip6);
int         INET_util_addr_is_special (const IN_ADDR *ip4, const IN6_ADDR *ip6, const char **remark);
int         INET_util_addr_is_global (const IN_ADDR *ip4, const IN6_ADDR *ip6);

int         INET_util_network_len32 (DWORD hi, DWORD lo);
int         INET_util_network_len128 (const IN6_ADDR *a, const IN6_ADDR *b);
int         INET_util_range4cmp (const IN_ADDR *addr1, const IN_ADDR *addr2, int prefix_len);
int         INET_util_range6cmp (const IN6_ADDR *addr1, const IN6_ADDR *addr2, int prefix_len);

DWORD       INET_util_download_file (const char *file, const char *url);
int         INET_util_touch_file (const char *file);
void        INET_util_get_mask4 (IN_ADDR *out, int bits);
void        INET_util_get_mask6 (IN6_ADDR *out, int bits);
void        INET_util_test_mask4 (void);
void        INET_util_test_mask6 (void);

const char *INET_util_get_ip_num (const IN_ADDR *ip4, const IN6_ADDR *ip6);
const char *INET_util_in6_mask_str (const IN6_ADDR *ip6);
bool        INET_util_get_CIDR_from_IPv4_string (const char *str, IN_ADDR *res, int *cidr_len);
bool        INET_util_get_CIDR_from_IPv6_string (const char *str, IN6_ADDR *res, int *cidr_len);

