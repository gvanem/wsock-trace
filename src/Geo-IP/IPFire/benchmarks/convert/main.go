// Writes the networks of an IPFire Location Database as two databases in the
// MaxMind DB format, so that libmaxminddb can be benchmarked with exactly the
// same data as libloc: one has the country of every network, the other its ASN.
//
//	convert NETWORKS.TSV COUNTRY.MMDB ASN.MMDB
//
// NETWORKS.TSV is what ../dump.py writes. See ../README.md.
package main

import (
	"bufio"
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/maxmind/mmdbwriter"
	"github.com/maxmind/mmdbwriter/mmdbtype"
)

// The records have the same fields as those of the DB-IP Lite databases that
// the benchmark reads, but only the ones that the benchmark looks at.
func newTree(name string) *mmdbwriter.Tree {
	tree, err := mmdbwriter.New(mmdbwriter.Options{
		DatabaseType:            name,
		IPVersion:               6,
		RecordSize:              24,
		IncludeReservedNetworks: true,
	})
	if err != nil {
		log.Fatal(err)
	}

	return tree
}

func write(tree *mmdbwriter.Tree, path string) {
	f, err := os.Create(path)
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()

	if _, err := tree.WriteTo(f); err != nil {
		log.Fatal(err)
	}
}

func main() {
	if len(os.Args) != 4 {
		log.Fatalf("Usage: %s NETWORKS.TSV COUNTRY.MMDB ASN.MMDB", os.Args[0])
	}

	f, err := os.Open(os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()

	countries := newTree("IPFire-Location-Country")
	asns := newTree("IPFire-Location-ASN")

	var numCountries, numASNs int

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Split(scanner.Text(), "\t")
		if len(fields) != 3 {
			log.Fatalf("Invalid line: %q", scanner.Text())
		}

		_, network, err := net.ParseCIDR(fields[0])
		if err != nil {
			log.Fatal(err)
		}

		if fields[1] != "-" {
			record := mmdbtype.Map{
				"country": mmdbtype.Map{"iso_code": mmdbtype.String(fields[1])},
			}

			if err := countries.Insert(network, record); err != nil {
				log.Fatalf("%s: %v", fields[0], err)
			}
			numCountries++
		}

		asn, err := strconv.ParseUint(fields[2], 10, 32)
		if err != nil {
			log.Fatal(err)
		}

		if asn != 0 {
			record := mmdbtype.Map{
				"autonomous_system_number": mmdbtype.Uint32(asn),
			}

			if err := asns.Insert(network, record); err != nil {
				log.Fatalf("%s: %v", fields[0], err)
			}
			numASNs++
		}
	}

	if err := scanner.Err(); err != nil {
		log.Fatal(err)
	}

	write(countries, os.Args[2])
	write(asns, os.Args[3])

	fmt.Printf("Wrote %d networks with a country and %d with an ASN\n", numCountries, numASNs)
}
