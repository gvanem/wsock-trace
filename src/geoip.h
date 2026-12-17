/**\file    geoip.h
 * \ingroup Geoip
 */
#pragma once

#include "common.h"
#include "smartlist.h"
#include "init.h"

/**\typedef ip4_node
 * The IPv4-address structure with a short-country.
 */
typedef struct ipv4_node {
        DWORD low;          /**< The lowest address for this node */
        DWORD high;         /**< The highest address for this node */
        char  country [3];  /**< The short country name of this node */
      } ipv4_node;

/**\typedef ip4_node
 * The IPv6-address structure with a short-country.
 */
typedef struct ipv6_node {
        IN6_ADDR  low;          /**< The lowest address for this node */
        IN6_ADDR  high;         /**< The highest address for this node */
        char      country [3];  /**< The short country name of this node */
      } ipv6_node;

/**\typedef ip2loc_entry
 * A structure as returned from functions in ip2loc.c.
 */
typedef struct ip2loc_entry {
        char   country_short [3];    /**< The short country name of this entry */
        char   country_long  [30];   /**< The full country name of this entry */
        char   city [40];            /**< The city name of this entry (if any) */
        char   region [40];          /**< The region name of this entry (if any) */
        float  latitude;             /**< The latitude of this entry (if any) */
        float  longitude;            /**< The longitude of this entry (if any) */
      } ip2loc_entry;

/**\typedef position
 * A structure returned from `geoip_get_position_by_ipv4()` and `geoip_get_position_by_ipv6()`.
 */
typedef struct position {
        float  latitude;           /**< The latitude of this entry (if any) */
        float  longitude;          /**< The longitude of this entry (if any) */
      } position;

int             geoip_init (DWORD *_num4, DWORD *_num6);
void            geoip_exit (void);
const char     *geoip_get_country_by_ipv4 (const IN_ADDR *addr);
const char     *geoip_get_country_by_ipv6 (const IN6_ADDR *addr);
const char     *geoip_get_long_name_by_id (int number);
const char     *geoip_get_long_name_by_A2 (const char *short_name);
const char     *geoip_get_location_by_ipv4 (const IN_ADDR *ip4);
const char     *geoip_get_location_by_ipv6 (const IN6_ADDR *ip6);
const position *geoip_get_position_by_ipv4 (const IN_ADDR  *ip4);
const position *geoip_get_position_by_ipv6 (const IN6_ADDR *ip6);
const char     *geoip_get_short_name_by_idx (int idx);
const char     *geoip_get_continent_name (int continent);
const char     *geoip_get_map_url (const position *pos);

uint64 geoip_get_stats_by_idx    (int idx);
uint64 geoip_get_stats_by_number (int number);
void   geoip_num_unique_countries (DWORD *num_ip4,     DWORD *num_ip6,
                                   DWORD *num_ip2loc4, DWORD *num_ip2loc6);

/** Functions defined in `ip2loc.c`.
 */
bool  ip2loc_init (void);
void  ip2loc_exit (void);
bool  ip2loc_get_ipv4_entry (const IN_ADDR *addr, ip2loc_entry *out);
bool  ip2loc_get_ipv6_entry (const IN6_ADDR *addr, ip2loc_entry *out);
DWORD ip2loc_num_ipv4_entries (void);
DWORD ip2loc_num_ipv6_entries (void);
DWORD ip2loc_index_errors (void);
