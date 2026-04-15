// crawler scans cloud IP addresses using honey DNS configurations to measure
// adversarial exploitation of latent cloud configurations. For each target IP,
// it generates an encrypted DNS subdomain (resolved by the honey DNS server),
// then probes the IP via HTTP, HTTPS, and SSH with that hostname.
//
// Results are written as newline-delimited JSON to stdout.
//
// See: "Honey Configs: Measuring The Emerging Exploitation of Cloud IP Address
// Reuse" (IMC 2026).
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"time"

	"github.com/ericpauley/honey-configs/internal/crawler"
)

func main() {
	bgpTable := flag.String("bgp-table", "", "path to JSONL file of BGP prefix/ASN entries")
	asnFile := flag.String("asn-file", "", "path to newline-delimited list of ASN integers")
	domain := flag.String("domain", "", "honey domain (e.g. example.com)")
	threads := flag.Int("threads", 1000, "number of parallel scan workers")
	limit := flag.Int("limit", 0, "maximum IPs to scan (0 = unlimited)")
	localAddr := flag.String("local-addr", "", "local IP address to bind outbound connections to")
	rescanFile := flag.String("rescan", "", "re-scan IPs from a previous JSONL result file (optionally .zst)")
	userAgent := flag.String("user-agent", "Mozilla/5.0 (compatible; HoneyConfigScan/1.0; research scanner)", "HTTP User-Agent header")
	flag.Parse()

	if *domain == "" {
		fmt.Fprintln(os.Stderr, "-domain is required")
		os.Exit(1)
	}

	if *localAddr != "" {
		ip := net.ParseIP(*localAddr)
		if ip == nil {
			fmt.Fprintf(os.Stderr, "invalid -local-addr: %s\n", *localAddr)
			os.Exit(1)
		}
		crawler.Dialer = &net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
			LocalAddr: &net.TCPAddr{IP: ip},
		}
	}

	cfg := crawler.Config{
		BGPTablePath: *bgpTable,
		ASNFilePath:  *asnFile,
		Domain:       *domain,
		Threads:      *threads,
		Limit:        *limit,
		UserAgent:    *userAgent,
	}

	var inChan chan crawler.ScanQueueEntry

	if *rescanFile != "" {
		inChan = crawler.ReadExistingIPChan(*rescanFile)
	} else {
		if *bgpTable == "" || *asnFile == "" {
			fmt.Fprintln(os.Stderr, "-bgp-table and -asn-file are required (or use -rescan)")
			os.Exit(1)
		}
		data, err := crawler.GetBGPData(cfg)
		if err != nil {
			log.Fatal(err)
		}
		inChan = crawler.GetIPChan(data, cfg.Limit)
	}

	out := crawler.ScanIPs(inChan, cfg)
	enc := json.NewEncoder(os.Stdout)
	for result := range out {
		enc.Encode(result)
	}
}
