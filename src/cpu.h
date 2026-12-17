/**\file    cpu.h
 * \ingroup Misc
 */
#pragma once

void cpu_init (void);
void cpu_GetSystemTimePreciseAsFileTime (FILETIME *ft);
void print_thread_times (HANDLE thread);
void print_process_times (void);
void print_perf_times (void);

