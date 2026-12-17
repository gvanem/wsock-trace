/**\file    iana.h
 * \ingroup IANA
 */
#pragma once

#include "wsock_defs.h"

/** \typedef struct IANA_record
 */
typedef struct IANA_record {
        /**
         * The address family for this record:
         * `AF_INET` or `AF_INET6`. Or `-1` is the record is invalid.
         */
        int  family;

        /** The prefix-length for the below network block.
         */
        int  mask;

        /** The network number of this block.
         */
        union {
          IN_ADDR  ip4;
          IN6_ADDR ip6;
        } net_num;

        /** RIR (Regional Internet Registry) like IANA, APNIC, ARIN, AFRINIC and RIPE.
         *  and things like "Administered by ..."
         */
        char misc [100];

        /** The date this network block was added.
         */
        char date [30];

        /** The WHOIS address for this network block.
         */
        char whois [100];

        /** The RDAP address for this network block.
         */
        char url [100];

        /** The status for this network block.
         */
        char status[100];

        /**
         * \todo The smartlist for a `delegated` RIR array.
         */
        void *rir_list;
      } IANA_record;

void iana_init (void);
void iana_exit (void);
void iana_dump (void);
void iana_report (void);
int  iana_find_by_ip4_address (const IN_ADDR *ip4, IANA_record *rec);
int  iana_find_by_ip6_address (const IN6_ADDR *ip6, IANA_record *rec);
void iana_print_rec (const char *intro, const IANA_record *rec);
