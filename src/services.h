/**\file    services.h
 * \ingroup inet_util
 */
#pragma once

void services_file_init (void);
void services_file_exit (void);

const SERVENT *ws_getservbyport (uint16_t port, const char *proto, bool fallback, bool do_wstrace);
