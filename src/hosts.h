/**\file    hosts.h
 * \ingroup inet_util
 */
#pragma once

void hosts_file_init  (void);
void hosts_file_exit  (void);
int  hosts_file_check_hostent   (const char *name, const HOSTENT *he);
int  hosts_file_check_addrinfo  (const char *name, const ADDRINFOA *ai);
int  hosts_file_check_addrinfoW (const wchar_t *name, const ADDRINFOW *aiW);
