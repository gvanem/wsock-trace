/**\file    firewall.h
 * \ingroup Misc
 */
#pragma once

void        fw_report (void);
bool        fw_enumerate_callouts (void);
bool        fw_monitor_start (void);
void        fw_monitor_stop (bool force);
const char *fw_strerror (DWORD err);
void        fw_warning_sound (void);

