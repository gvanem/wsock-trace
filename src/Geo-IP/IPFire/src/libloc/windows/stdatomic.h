/*
 * This file is part of FFmpeg.
 *
 * FFmpeg is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * FFmpeg is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with FFmpeg; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA
 */

#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <stddef.h>
#include <stdint.h>
#include <windows.h>

#if !defined(_Atomic) && defined(_MSC_VER) && !defined(__clang__)
#define _Atomic(type) type
#endif

#define atomic_init(obj, value)  do {                \
                                   *(obj) = (value); \
                                 } while (0)

typedef intptr_t atomic_flag;
typedef intptr_t atomic_int;
typedef intptr_t atomic_uint;
typedef intptr_t atomic_long;
typedef intptr_t atomic_ulong;

#define atomic_store(object, desired)  do {                     \
                                         *(object) = (desired); \
                                         MemoryBarrier();       \
                                       } while (0)

#define atomic_load(object)                              (MemoryBarrier(), *(object))
#define atomic_load_explicit(object, order)              atomic_load (object)
#define atomic_exchange(object, desired)                 (int) InterlockedExchangePointer ((void *volatile*)(object), (void*)(desired))
#define atomic_exchange_explicit(object, desired, order) atomic_exchange (object, desired)

static inline int atomic_compare_exchange_strong (intptr_t *object, intptr_t *expected, intptr_t desired)
{
  intptr_t old = *expected;

  *expected = (intptr_t) InterlockedCompareExchangePointer ((void *volatile*)object, (void*)desired, (void*)old);
  return (*expected == old);
}

#ifdef _WIN64
  #define atomic_fetch_add(object, operand)  InterlockedExchangeAdd64 (object, operand)
  #define atomic_fetch_sub(object, operand)  InterlockedExchangeAdd64 (object, -(operand))
#else
  #define atomic_fetch_add(object, operand)  InterlockedExchangeAdd ((volatile long*)(object), operand)
  #define atomic_fetch_sub(object, operand)  InterlockedExchangeAdd ((volatile long*)(object), -(operand))
#endif

#define atomic_fetch_add_explicit(object, operand, order)  atomic_fetch_add (object, operand)
#define atomic_fetch_sub_explicit(object, operand, order)  atomic_fetch_sub (object, operand)
#define atomic_flag_test_and_set(object)                   atomic_exchange (object, 1)

