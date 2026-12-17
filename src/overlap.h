/**\file    overlap.h
 * \ingroup Main
 */
#pragma once

typedef BOOL (WINAPI *func_WSAGetOverlappedResult) (
                           SOCKET         s,
                           WSAOVERLAPPED *ov,
                           DWORD         *transferred,
                           BOOL           wait,
                           DWORD         *flags);

extern func_WSAGetOverlappedResult p_WSAGetOverlappedResult;

void  overlap_init (void);
void  overlap_exit (void);

void  overlap_store (SOCKET s, WSAOVERLAPPED *ov, DWORD num_bytes, bool is_recv);
void  overlap_recall (SOCKET s, const WSAOVERLAPPED *ov, DWORD bytes);
void  overlap_recall_all (const WSAEVENT *ev);
void  overlap_remove (SOCKET s);
bool  overlap_transferred (SOCKET s, const WSAOVERLAPPED *ov, DWORD *transferred);
char *overlap_trace_buf (void);
