// buildns is a utility that generates a honey DNS subdomain for a given IP
// address and domain. The output can be used to manually test the DNS server
// or to construct scan targets.
//
// Usage: buildns <ip> <domain>
package main

import (
	"fmt"
	"log"
	"net/netip"
	"os"
	"time"

	"github.com/ericpauley/honey-configs/internal/crypt"
	hdns "github.com/ericpauley/honey-configs/internal/dns"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintf(os.Stderr, "usage: %s <ip> <domain>\n", os.Args[0])
		os.Exit(1)
	}

	ip, err := netip.ParseAddr(os.Args[1])
	if err != nil {
		log.Fatalf("invalid IP %q: %v", os.Args[1], err)
	}
	domain := os.Args[2]

	data := hdns.RecordData{
		IP:        ip,
		Timestamp: time.Now(),
	}
	encrypted, err := crypt.Encrypt(hdns.Encode(data), []byte(domain))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(encrypted + "." + domain)
}
