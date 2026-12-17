/**\file    wsock_trace.h
 * \ingroup Main
 */
#pragma once

extern int volatile cleaned_up;
extern int volatile startup_count;

void             load_ws2_funcs (void);
const LoadTable *find_ws2_func_by_name (const char *func);
int              WSAError_save_restore (int pop);

#define WSAERROR_PUSH()  WSAError_save_restore (0)
#define WSAERROR_POP()   WSAError_save_restore (1)

