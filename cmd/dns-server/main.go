// dns-server is the honey configuration authoritative DNS nameserver. It
// serves encrypted subdomains that resolve to target IP addresses, allowing
// measurement of adversarial certificate issuance and exploitation of latent
// cloud configurations.
//
// See: "Honey Configs: Measuring The Emerging Exploitation of Cloud IP Address
// Reuse" (IMC 2026).
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"

	hdns "github.com/ericpauley/honey-configs/internal/dns"
)

func main() {
	configPath := flag.String("config", "config.json", "path to domain configuration JSON file")
	logDir := flag.String("log-dir", "logs", "directory for hourly query log files")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	if err := hdns.ListenAndServe(ctx, *configPath, *logDir); err != nil {
		log.Fatal(err)
	}
}
