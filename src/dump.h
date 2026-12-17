/**\file    dump.h
 * \ingroup Main
 */
#pragma once

void    check_all_search_lists (void);
size_t  size_fd_set    (const fd_set *fd);
fd_set *copy_fd_set    (const fd_set *fd);
fd_set *copy_fd_set_to (fd_set *dst, const fd_set *src);

void dump_addrinfo   (const char *name, const ADDRINFOA *ai);
void dump_addrinfoW  (const wchar_t *name, const ADDRINFOW *ai);
void dump_data       (const void *data_p, unsigned data_len);
void dump_wsabuf     (const WSABUF *bufs, DWORD num_bufs);
void dump_wsamsg     (const WSAMSG *msg, int rc);
void dump_tcp_info_v0(const TCP_INFO_v0 *info, int err_code);
void dump_tcp_info_v1(const TCP_INFO_v1 *info, int err_code);
void dump_icmp_error (const ICMP_ERROR_INFO *icmp_error);

void dump_hostent   (const char *name, const HOSTENT *h);
void dump_servent   (const SERVENT *s);
void dump_protoent  (const PROTOENT *p);
void dump_nameinfo  (const char *host, const char *serv, DWORD flags);
void dump_nameinfow (const wchar_t *host, const wchar_t *serv, DWORD flags);
void dump_select    (const fd_set *rd, const fd_set *wr, const fd_set *ex, int indent);
void dump_wsapollfd (const WSAPOLLFD *fd_array, ULONG fds, int indent, bool output);

void dump_wsaprotocol_info (char ascii_or_wide, const void *proto_info, const void *provider_path_func);
void dump_events           (const WSANETWORKEVENTS *in_events, const WSANETWORKEVENTS *out_events);
void dump_extension_funcs  (const GUID *guid, const void *out_buf);

void dump_wsanamespace_infoA   (const WSANAMESPACE_INFOA   *info, int index);
void dump_wsanamespace_infoW   (const WSANAMESPACE_INFOW   *info, int index);
void dump_wsanamespace_infoExA (const WSANAMESPACE_INFOEXA *info, int index);
void dump_wsanamespace_infoExW (const WSANAMESPACE_INFOEXW *info, int index);

void dump_countries          (int family, const char **addresses);
void dump_countries_sockaddr (const SOCKADDR *sa);
void dump_countries_addrinfo (const ADDRINFOA *ai);

void dump_IANA_addresses (int family, const char **addresses);
void dump_IANA_sockaddr  (const SOCKADDR *sa);
void dump_IANA_addrinfo  (const ADDRINFOA *ai);

void dump_ASN_addresses  (int family, const char **addresses);
void dump_ASN_sockaddr   (const SOCKADDR *sa);
void dump_ASN_addrinfo   (const ADDRINFOA *ai);

void dump_DNSBL          (int family, const char **addresses);
void dump_DNSBL_sockaddr (const SOCKADDR *sa);
void dump_DNSBL_addrinfo (const ADDRINFOA *ai);

const char *socket_family (int family);
const char *socket_type (int type);
const char *socket_flags (int flags);
const char *socklevel_name (int level);
const char *sockopt_name (int level, int opt);
const char *sockopt_value (int level, int opt, const char *opt_val, int opt_len);
const char *protocol_name (int proto);
const char *ioctlsocket_cmd_name (long cmd);

const char *wsasocket_flags_decode (int flags);
const char *ai_flags_decode (int flags);
const char *getnameinfo_flags_decode (int flags);
const char *event_bits_decode (long flag);
const char *get_sio_name (DWORD code);
const char *get_addrinfo_hint  (const ADDRINFOA *hint, size_t indent);
const char *get_addrinfo_hintW (const ADDRINFOW *hint, size_t indent);
