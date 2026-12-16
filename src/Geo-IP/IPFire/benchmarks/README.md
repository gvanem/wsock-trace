# Benchmarks

This directory has the programs that compare lookups in libloc with lookups in
[libmaxminddb](https://github.com/maxmind/libmaxminddb), which reads databases in
the MaxMind DB format, and the results.

We compare them in two ways:

* **The same data.** `dump.py` and `convert/` write the networks of the IPFire
  Location Database as two databases in the MaxMind DB format, one with the
  country and one with the ASN. Both libraries then look up exactly the same
  networks, and what is left is the difference between the formats and the
  libraries. This is the comparison that we would quote.
* **DB-IP Lite.** Like the IPFire Location Database, it can be downloaded without
  an account, and it is what somebody who uses the MaxMind DB format would
  actually have. It needs two databases for the country and the Autonomous System
  of an address, and both are read with libmaxminddb, so that the results apply
  to all databases in that format.

Two different databases do not know the same networks, so that the libraries
answer "not found" for different addresses, which are the fastest lookups, and
the records in them have different fields, which are not equally expensive to
read. The first comparison has neither problem. The second one does, which is
why its results are further apart.

## Results

All lookups return the country and the ASN, unless they say otherwise. libmaxminddb
needs two lookups for that, one in each database.

The IPFire Location Database is the one that is being published since libloc
0.9.20, which writes the tree depth-first, so that a lookup has to wait for
memory less often and stores identical data only once. Databases from before that are about a quarter larger and slower to look up.

In C, 85.9% of the IPv4 addresses and all of the IPv6 addresses have a country
in the IPFire Location Database, which is the same for the converted databases
(with DB-IP Lite, it is 86.2% and 100.0%).

### C, one thread

| Lookup | libloc | libmaxminddb, same data | libmaxminddb, DB-IP Lite |
|---|--:|--:|--:|
| IPv4, country only | | 227–269 ns | 374–401 ns |
| IPv4, country + ASN | 281–337 ns | 517–561 ns | 666–736 ns |
| IPv6, country only | | 460–483 ns | 492–529 ns |
| IPv6, country + ASN | 572–639 ns | 927–1023 ns | 919–1044 ns |

With the same data, libloc needs 1.5 to 1.8 times less time than libmaxminddb.
With DB-IP Lite, it is 2.2 to 2.6 times for IPv4 and 1.4 to 1.8 for IPv6.

The ranges are the results of three runs, which were a few minutes apart, for
libmaxminddb and of all six for libloc, which does not depend on which
MaxMind DB it is compared with.

### C, more than one thread

Millions of lookups per second, country + ASN:

| Threads | 1 | 2 | 4 | 8 | 16 |
|---|--:|--:|--:|--:|--:|
| libloc, IPv4 | 2.7–3.4 | 3.5–4.8 | 5.0–7.2 | 5.6–6.3 | 5.3–6.6 |
| libmaxminddb, same data, IPv4 | 1.7–1.8 | 2.8–3.1 | 4.1–4.9 | 4.5–6.1 | 4.5–6.3 |
| libmaxminddb, DB-IP Lite, IPv4 | 1.2–1.4 | 2.2–2.5 | 3.9–4.7 | 4.3–6.2 | 4.4–6.2 |
| libloc, IPv6 | 1.5–1.7 | 2.3–2.9 | 3.6–4.4 | 4.6–5.8 | 4.8–6.0 |
| libmaxminddb, same data, IPv6 | 0.9–1.0 | 1.5–2.0 | 3.0–3.4 | 4.8–5.4 | 4.7–5.8 |
| libmaxminddb, DB-IP Lite, IPv6 | 1.0–1.1 | 1.6–2.0 | 2.5–3.4 | 4.5–6.3 | 4.5–6.1 |

The machine has 16 virtual CPUs, which it shares with other virtual machines, so
that the results for 8 and 16 threads vary a lot, and with that many threads
there is no difference between the libraries that is bigger than the variation.

### Python

| Lookup | libloc | maxminddb, same data | maxminddb, DB-IP Lite |
|---|--:|--:|--:|
| IPv4, country only | | 0.92–0.99 µs | 5.0–5.5 µs |
| IPv4, country + ASN | 0.66–0.92 µs | 1.7–2.1 µs | 6.3–7.0 µs |
| IPv6, country only | | 1.4–1.8 µs | 6.2–6.3 µs |
| IPv6, country + ASN | 1.1–1.5 µs | 2.5–3.2 µs | 7.4–7.8 µs |

The maxminddb module uses its C extension (`MODE_MMAP_EXT`). It returns
everything that the database knows about an address as a dictionary. That is
what makes it so much slower with DB-IP Lite, whose records have the names of
the country and the continent in ten languages, than with the converted
databases, where a record has one field.

### Size and memory

| | IPFire Location Database | Same data, MaxMind DB | DB-IP Lite |
|---|--:|--:|--:|
| Files | 41.7 MB | 8.4 MB (country) + 7.6 MB (ASN) | 8.4 MB (country) + 9.7 MB (ASN) |
| In memory after 10 million lookups | 36.3 MiB | 15.3 MiB | 17.2 MiB |
| Opening | 0.29–0.48 ms | 0.30–0.37 ms (both) | 0.27–0.28 ms (both) |

Both are mapped into memory, so that the memory is the page cache, which all
programs that use the same file share. It is not a cache of the libraries.

The IPFire Location Database is larger, because it knows more about every
network: whether it belongs to an anonymous proxy, a satellite provider or an
anycast network, or is on a list of networks that should be dropped, and it has
the names of all Autonomous Systems and countries. The format also stores the
network of every node in the tree in its own field, while the MaxMind DB format
stores it in the pointer to the node.

### Do they agree?

The converted databases return the same as libloc for every address, which is how
we know that the conversion is correct. DB-IP Lite does not, of course.

Of the addresses where both databases know the country or the ASN:

| | Same country | Same ASN |
|---|--:|--:|
| IPv4 | 96.7% of 171720 | 99.3% of 144119 |
| IPv6 | 55.4% of 200000 | 97.3% of 100605 |

Most of the IPv4 addresses with a different country are in the United States
according to one database, and in Canada according to the other.

The IPv6 addresses are random addresses in networks that have been allocated,
of which most are large and only used in small parts. The IPFire Location Database
returns the country that the Regional Internet Registry has allocated the network
to, which is EU for many networks in Europe, and AU for some of APNIC. DB-IP Lite
returns a country for every part of such a network. Neither of them is wrong,
but they rarely agree. This says nothing about which database is more accurate,
which this benchmark does not measure.

## How we measured

### Versions

| | Version |
|---|---|
| libloc | 0.9.20 |
| libmaxminddb | 1.12.2 (Debian package 1.12.2-1) |
| maxminddb for Python | 2.6.3 (Debian package 2.6.3-1+b1) |
| IPFire Location Database | 2026-12-07 04:48:19 UTC, as published |
| DB-IP Country Lite | 2026-12 (built 2026-12-01 02:37:53 UTC) |
| DB-IP ASN Lite | 2026-12 (built 2026-12-01 02:43:01 UTC) |
| Converter | Go 1.24.4 with github.com/maxmind/mmdbwriter 1.2.0 |
| Compiler | GCC 14.2.0 (Debian 14.2.0-19) |
| Python | 3.13.5 |
| Operating system | Debian GNU/Linux 13 (trixie), Linux 6.12.113+deb13-cloud-amd64 |

libloc has been built with `-O3 -flto` and the benchmark with the flags that
Debian builds packages with (`dpkg-buildflags`), which use `-O2`. libmaxminddb
and the maxminddb module are the packages of Debian. In earlier runs, libloc
was built with the flags of Debian, too, and building it with `-O3` or with
link-time optimisation made no difference that could be measured.

### Machine

A virtual machine (KVM) on our Proxmox cluster with 16 virtual CPUs of an Intel
Xeon E5-2690 v4 at 2.6 GHz (2 sockets with 8 cores, 32 MiB of L3 cache in total)
and 125 GiB of memory, which was also running other work. The load average was
about 1 before the benchmarks were started. The files were on a tmpfs, so that
they were in memory all the time.

### Addresses

The same addresses are used for both libraries, and they are the same in every run:

* 1000000 random IPv4 addresses (200000 in Python), of which 86% have a country.
* 1000000 IPv6 addresses (200000 in Python), which are random addresses in a
  random network of the 825650 IPv6 networks that have a country in the IPFire
  Location Database. Random IPv6 addresses would almost all be in space that has
  never been allocated, where both databases find nothing very quickly.

In C, all addresses are being looked up five times, and we take the median. Every
lookup reads the country and the ASN of what it has found. In Python, we take the
fastest of three times, and the ranges are the results of three runs.

With more than one thread, every thread looks up its own part of the addresses.

The memory is what `/proc/self/smaps` says is resident of the database files.

## Running the benchmarks

You need libloc, libmaxminddb with its headers, the maxminddb module for Python,
an IPFire Location Database and, for the comparison with DB-IP Lite, both of its
databases in the MaxMind DB format:

	curl -O https://location.ipfire.org/databases/1/location.db.xz
	curl -O https://download.db-ip.com/free/dbip-country-lite-2026-12.mmdb.gz
	curl -O https://download.db-ip.com/free/dbip-asn-lite-2026-12.mmdb.gz

	unxz location.db.xz
	gunzip dbip-*.mmdb.gz

To compare with the same data, write the networks of the IPFire Location Database
and convert them. This needs Go:

	python3 dump.py location.db networks.tsv
	(cd convert && go build -o convert)
	convert/convert networks.tsv ipfire-country.mmdb ipfire-asn.mmdb

Build and run the benchmark in C once for each pair of MaxMind DB databases:

	gcc $(dpkg-buildflags --get CFLAGS) -o lookup lookup.c -lloc -lmaxminddb -lpthread
	./lookup location.db ipfire-country.mmdb ipfire-asn.mmdb
	./lookup location.db dbip-country-lite-2026-12.mmdb dbip-asn-lite-2026-12.mmdb

It takes a few minutes. Pass `libloc` or `mmdb` as the fourth argument to only
run the benchmarks of one of them.

Run the benchmark in Python:

	python3 lookup.py location.db ipfire-country.mmdb ipfire-asn.mmdb
	python3 lookup.py location.db dbip-country-lite-2026-12.mmdb dbip-asn-lite-2026-12.mmdb

If libloc is not installed, use `PYTHONPATH` to point to the one that you have
built, but not with `python3 -I`, which ignores it.

DB-IP Lite is licensed under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) by
[DB-IP](https://db-ip.com).
