#!/usr/bin/python3
#
# Writes the networks of an IPFire Location Database to a file, one network per
# line: the network, its country (or "-") and its ASN (or 0), separated by tabs.
#
#   dump.py LOCATION.DB NETWORKS.TSV
#
# The networks do not overlap, so convert/ can write them in any order to
# another format. See README.md for how to run it.
#

import sys

import location

path, output = sys.argv[1:3]

db = location.Database(path)

n = 0

with open(output, "w") as f:
	for network in db.networks_flattened:
		country = network.country_code or "-"
		asn = network.asn or 0

		# Nothing to write for networks that we know nothing about
		if country == "-" and not asn:
			continue

		f.write("%s\t%s\t%d\n" % (network, country, asn))
		n += 1

print("Wrote %d networks" % n, file=sys.stderr)
