/**\file    common.h
 * \ingroup Main
 */
#pragma once

#include "wsock_defs.h"

#if defined(IN_WSOCK_TRACE_C) && (defined(UNICODE) || defined(_UNICODE))
  #error "Compiling this as UNICODE breaks in countless ways."
#endif

#undef  WINSOCK_API_LINKAGE
#define WINSOCK_API_LINKAGE

#include <winsock2.h>
#include <ws2tcpip.h>
#include <objbase.h>
#include <share.h>   /* _SH_DENYWR */

#if !defined(_WIN32_WINNT) || (_WIN32_WINNT < 0x0600) || !defined(POLLRDNORM)
  /*
   * Ripped from MS's <winsock2.h>:
   */
  #define POLLERR     0x0001
  #define POLLHUP     0x0002
  #define POLLNVAL    0x0004

  #define POLLWRNORM  0x0010
  #define POLLOUT     POLLWRNORM
  #define POLLWRBAND  0x0020

  #define POLLRDNORM  0x0100
  #define POLLRDBAND  0x0200
  #define POLLIN      (POLLRDNORM | POLLRDBAND)
  #define POLLPRI     0x0400

  typedef struct pollfd {
          SOCKET  fd;
          SHORT   events;
          SHORT   revents;
        } WSAPOLLFD, *LPWSAPOLLFD;
#endif

/*
 * Generic debug and trace macro. Print to 'g_cfg.trace_stream' (default 'stdout')
 * if 'g_cfg.trace_level' is above or equal 'level'.
 *
 * Do not confuse this with the 'WSTRACE()' macro in wsock_trace.c.
 * The 'TRACE()'   macro shows what wsock_trace-*.dll is doing.
 * The 'WSTRACE()' macro shows what the *user* of wsock_trace-*.dll is doing.
 *
 */
#define TRACE(level, fmt, ...)                                      \
                           do {                                     \
                             if (g_cfg.trace_level >= level)        \
                                debug_printf (__FILE__, __LINE__,   \
                                              fmt, ## __VA_ARGS__); \
                           } while (0)

#define WARNING(fmt, ...)  do {                                     \
                             fprintf (stderr, fmt, ## __VA_ARGS__); \
                           } while (0)

#define FATAL(fmt, ...)    do {                                         \
                             fprintf (stderr, "\nFatal error: %s(%u): " \
                                      fmt, __FILE__, __LINE__,          \
                                      ## __VA_ARGS__);                  \
                             g_data.fatal_error = 1;                    \
                             if (IsDebuggerPresent())                   \
                                  abort();                              \
                             else ExitProcess (GetCurrentProcessId());  \
                           } while (0)

#define FREE(p)   (p ? (void) (free(p), p = NULL) : (void)0)

void debug_printf (const char *file, unsigned line,
                   _Printf_format_string_ const char *fmt, ...) ATTR_PRINTF (3,4);

int    C_printf   (_Printf_format_string_ const char *fmt, ...)          ATTR_PRINTF (1,2);
int    C_vprintf  (_Printf_format_string_ const char *fmt, va_list args) ATTR_PRINTF (1,0);
int    C_puts     (const char *str);
int    C_puts_raw (const char *str);
int    C_putc     (int ch);
int    C_putc_raw (int ch);
int    C_indent   (size_t indent);
size_t C_flush    (void);
int    C_level_save_restore (int pop);

/* Init/exit functions for stuff in common.c.
 */
void common_init (void);
void common_exit (void);


/* Generic search-list type.
 */
typedef struct search_list {
        unsigned    value;
        const char *name;
      } search_list;

/* Search-list type for WSA-Errors.
 */
typedef struct WSAE_search_list {
        DWORD       err;
        const char *short_name;
        const char *full_name;
      } WSAE_search_list;

/* Search-list type for GUIDs.
 */
typedef struct GUID_search_list {
        GUID        guid;
        const char *name;
      } GUID_search_list;

typedef struct GUID_search_list2 {
        const GUID *guid;
        const char *name;
      } GUID_search_list2;

/* Generic table for loading DLLs and functions from them.
 */
typedef struct LoadTable {
        const bool  optional;
        HINSTANCE   mod_handle;
        const char *mod_name;
        const char *func_name;
        void      **func_addr;
      } LoadTable;

int load_dynamic_table   (LoadTable *tab, int tab_size);
int unload_dynamic_table (LoadTable *tab, int tab_size);

const LoadTable *find_dynamic_table (const LoadTable *tab, int tab_size, const char *func_name);

char       *set_program_name (const char *argv0);
char       *ws_strerror (DWORD err, char *buf, size_t len);
char       *win_strerror (DWORD err);
char       *basename (const char *fname);
char       *dirname (const char *fname);
char       *fix_path (const char *path);
char       *fix_drive (char *path);
char       *copy_path (char *out_path, const char *in_path, char use);
const char *get_path (const char *apath, const wchar_t *wpath, bool *exist, bool *is_native);
const char *shorten_path (const char *path);
const char *list_lookup_name (unsigned value, const search_list *list, int num);
unsigned    list_lookup_value (const char *name, const search_list *list, int num);
const char *flags_decode (DWORD flags, const search_list *list, int num);
int         list_lookup_check (const search_list *list, int num, int *idx1, int *idx2);
DWORD       swap32 (DWORD val);
WORD        swap16 (WORD val);

char       *str_replace (int ch1, int ch2, char *str);
const char *str_hex_byte (BYTE val);
const char *str_hex_word (WORD val);
const char *str_hex_dword (DWORD val);
char       *str_rip  (char *s);
wchar_t    *str_ripw (wchar_t *s);
char       *str_ltrim (char *s);
char       *str_repeat (int ch, size_t num);
char       *str_reverse (char *str);
char       *str_ncpy (char *dst, const char *src, size_t len);
char       *str_ndup (const char *str, size_t max);
size_t      str_nlen (const char *s, size_t maxlen);
char       *str_tok_r (char *ptr, const char *sep, char **end);

const char *get_guid_string (const GUID *guid);
const char *get_guid_path_string (const GUID *guid);
const char *dword_str (DWORD val);
const char *qword_str (unsigned __int64 val);

char       *_utoa10w (int value, int width, char *buf);
char       *getenv_expand (const char *variable, char *buf, size_t size, unsigned line);
int         ws_setenv (const char *env, const char *val, int overwrite);
FILE       *fopen_excl (const char *file, const char *mode);
int         file_exists (const char *fname);

const char *get_dll_full_name (void);
const char *set_dll_full_name (HINSTANCE inst_dll);
const char *get_dll_short_name (void);
const char *get_dll_build_date (void);
const char *get_builder (bool show_dbg_rel);
const char *get_dll_version (void);
const char *get_compiler_ver (void);

void sock_list_add (SOCKET sock, int family, int type, int protocol);
void sock_list_remove (SOCKET sock);
int  sock_list_type (SOCKET sock, int *family, int *protocol);

/*
 * fnmatch() stuff:
 */
#define FNM_NOMATCH   1
#define FNM_NOESCAPE  0x01
#define FNM_PATHNAME  0x02
#define FNM_CASEFOLD  0x04

int fnmatch (const char *pattern, const char *string, int flags);

/*
 * For decoding 'WSAIoctl (sock, SIO_TCP_INFO, ...)':
 *
 * The more advanced 'TCP_INFO_v1' structure seems only to be valid for WinHTTP:
 *   https://docs.microsoft.com/en-us/windows/win32/winhttp/option-flags
 */
typedef struct local_TCP_INFO_v0 {
        uint32_t   State;       /* TCPSTATE_CLOSED=0, ... TCPSTATE_TIME_WAIT=10 */
        uint32_t   Mss;
        uint64_t   ConnectionTimeMs;
        uint8_t    TimestampsEnabled;
        uint32_t   RttUs;
        uint32_t   MinRttUs;
        uint32_t   BytesInFlight;
        uint32_t   Cwnd;
        uint32_t   SndWnd;
        uint32_t   RcvWnd;
        uint32_t   RcvBuf;
        uint64_t   BytesOut;
        uint64_t   BytesIn;
        uint32_t   BytesReordered;
        uint32_t   BytesRetrans;
        uint32_t   FastRetrans;
        uint32_t   DupAcksIn;
        uint32_t   TimeoutEpisodes;
        uint8_t    SynRetrans;
      } local_TCP_INFO_v0;

/*
 * Type-defined in the SDK `<shared/mstcpip.h>` as `TCP_INFO_v1` when
 * `NTDDI_VERSION >= NTDDI_WIN10_RS5`. Hence keep a private typedef here.
 *
 * Besides it's only usable on Win-10, Build 20348 or later.
 * Ref: https://docs.microsoft.com/en-us/windows/win32/api/mstcpip/ns-mstcpip-tcp_info_v1#requirements
 */
typedef struct local_TCP_INFO_v1 {
        uint32_t   State;
        uint32_t   Mss;
        uint64_t   ConnectionTimeMs;
        uint8_t    TimestampsEnabled;
        uint32_t   RttUs;
        uint32_t   MinRttUs;
        uint32_t   BytesInFlight;
        uint32_t   Cwnd;
        uint32_t   SndWnd;
        uint32_t   RcvWnd;
        uint32_t   RcvBuf;
        uint64_t   BytesOut;
        uint64_t   BytesIn;
        uint32_t   BytesReordered;
        uint32_t   BytesRetrans;
        uint32_t   FastRetrans;
        uint32_t   DupAcksIn;
        uint32_t   TimeoutEpisodes;
        uint8_t    SynRetrans;
        uint32_t   SndLimTransRwin;
        uint32_t   SndLimTimeRwin;
        uint64_t   SndLimBytesRwin;
        uint32_t   SndLimTransCwnd;
        uint32_t   SndLimTimeCwnd;
        uint64_t   SndLimBytesCwnd;
        uint32_t   SndLimTransSnd;
        uint32_t   SndLimTimeSnd;
        uint64_t   SndLimBytesSnd;
      } local_TCP_INFO_v1;

#define TCP_INFO_v0  local_TCP_INFO_v0
#define TCP_INFO_v1  local_TCP_INFO_v1

/**
 * \typedef local_ICMP_ERROR_INFO
 * This is in `<ws2ipdef.h>` on recent SDK's.
 */
typedef struct local_ICMP_ERROR_INFO {
        union {
          SOCKADDR_IN  Ipv4;
          SOCKADDR_IN6 Ipv6;
          uint16_t     si_family;
        } srcaddress;
        int      protocol;
        uint8_t  type;
        uint8_t  code;
      } local_ICMP_ERROR_INFO;

#define ICMP_ERROR_INFO local_ICMP_ERROR_INFO

/**
 * \typedef local_sockaddr_un
 * This is in `<afunix.h>` on recent SDK's.
 */
typedef struct local_sockaddr_un {
        short sun_family;       /* AF_UNIX */
        char  sun_path [108];   /* pathname */
      } LOCAL_SOCKADDR_UN;

#define SOCKADDR_UN LOCAL_SOCKADDR_UN

#ifndef AF_UNIX
#define AF_UNIX 1
#endif

#ifndef SIO_TCP_INFO
#define SIO_TCP_INFO   0xD8000027   /* == _WSAIORW (IOC_VENDOR, 39) */
#endif

#ifndef TCP_ICMP_ERROR_INFO
#define TCP_ICMP_ERROR_INFO 19
#endif

#ifndef _SH_DENYWR
#define _SH_DENYWR  0x20    /* deny write */
#endif
