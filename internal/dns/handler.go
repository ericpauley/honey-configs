package dns

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/ericpauley/honey-configs/internal/crypt"
)

// DomainConfig defines the configuration for a single domain served by the
// honey DNS nameserver.
type DomainConfig struct {
	Domain     string `json:"domain"`
	Expiration int    `json:"expiration"` // Maximum age (seconds) of a record before NXDOMAIN is returned.
	RootCNAME  string `json:"rootcname"`  // Optional: resolve the bare domain to this CNAME target.
	Nameserver string `json:"nameserver"` // IP address returned for NS/glue records.
}

// RecordData is the 8-byte payload encoded into each honey DNS subdomain:
// a 4-byte Unix timestamp and a 4-byte IPv4 address.
type RecordData struct {
	Timestamp time.Time
	IP        netip.Addr
}

// Encode serialises a RecordData into 8 bytes (little-endian timestamp + IPv4).
func Encode(data RecordData) []byte {
	var b []byte
	b = binary.LittleEndian.AppendUint32(b, uint32(data.Timestamp.Unix()))
	b = append(b, data.IP.AsSlice()...)
	return b
}

// Decode deserialises 8 bytes back into a RecordData.
func Decode(data []byte) (RecordData, error) {
	var d RecordData
	if len(data) != 8 {
		return d, fmt.Errorf("expected 8 bytes, got %d", len(data))
	}
	d.Timestamp = time.Unix(int64(binary.LittleEndian.Uint32(data[:4])), 0)
	ip, ok := netip.AddrFromSlice(data[4:8])
	if !ok {
		return d, errors.New("invalid IP")
	}
	d.IP = ip
	return d, nil
}

// recordLog is a single DNS query log entry.
type recordLog struct {
	Timestamp  time.Time   `json:"timestamp"`
	Msg        *mdns.Msg   `json:"msg"`
	Decoded    *RecordData `json:"decoded,omitempty"`
	RemoteAddr net.Addr    `json:"remote_addr"`
	ResolvedIP bool        `json:"resolved_ip"`
}

// ListenAndServe starts the honey DNS nameserver. It reads domain configs from
// configPath, serves DNS on :53 (UDP), and writes query logs as hourly
// zstd-compressed JSONL files under logDir. It blocks until ctx is cancelled.
func ListenAndServe(ctx context.Context, configPath, logDir string) error {
	configBytes, err := os.ReadFile(configPath)
	if err != nil {
		return fmt.Errorf("reading config %s: %w", configPath, err)
	}
	var domains []DomainConfig
	if err := json.Unmarshal(configBytes, &domains); err != nil {
		return fmt.Errorf("parsing config %s: %w", configPath, err)
	}
	if len(domains) == 0 {
		return errors.New("config contains no domains")
	}
	log.Printf("serving %d domain(s), logging to %s", len(domains), logDir)

	if err := os.MkdirAll(logDir, 0o755); err != nil {
		return fmt.Errorf("creating log dir: %w", err)
	}

	logChan := make(chan recordLog)

	mdns.HandleFunc(".", func(w mdns.ResponseWriter, r *mdns.Msg) {
		var entry recordLog
		entry.Msg = r
		entry.Timestamp = time.Now()
		entry.RemoteAddr = w.RemoteAddr()

		resp := new(mdns.Msg)
		resp.SetReply(r)

		defer func() {
			w.WriteMsg(resp)
			w.Close()
			select {
			case logChan <- entry:
			case <-time.After(5 * time.Second):
				log.Println("log channel send timed out")
			}
		}()

		if len(r.Question) != 1 {
			resp.SetRcode(r, mdns.RcodeServerFailure)
			return
		}

		name := strings.ToLower(r.Question[0].Name)

		for _, domain := range domains {
			if !strings.HasSuffix(name, domain.Domain+".") {
				continue
			}
			subdomain := strings.TrimSuffix(name, domain.Domain+".")
			subdomain = strings.TrimSuffix(subdomain, ".")

			resp.Authoritative = true
			resp.Ns = []mdns.RR{
				&mdns.NS{
					Hdr: mdns.RR_Header{Name: domain.Domain + ".", Rrtype: mdns.TypeNS, Class: mdns.ClassINET, Ttl: 86400},
					Ns:  "ns1." + domain.Domain + ".",
				},
				&mdns.NS{
					Hdr: mdns.RR_Header{Name: domain.Domain + ".", Rrtype: mdns.TypeNS, Class: mdns.ClassINET, Ttl: 86400},
					Ns:  "ns2." + domain.Domain + ".",
				},
			}

			// SOA for bare domain.
			if subdomain == "" && r.Question[0].Qtype == mdns.TypeSOA {
				resp.Answer = []mdns.RR{
					&mdns.SOA{
						Hdr:     mdns.RR_Header{Name: r.Question[0].Name, Rrtype: mdns.TypeSOA, Class: mdns.ClassINET, Ttl: 60},
						Ns:      "ns1." + domain.Domain + ".",
						Mbox:    "hostmaster." + domain.Domain + ".",
						Serial:  1,
						Refresh: 60, Retry: 60, Expire: 60, Minttl: 60,
					},
				}
				return
			}

			// NS records for bare domain.
			if subdomain == "" && r.Question[0].Qtype == mdns.TypeNS {
				nsIP := net.ParseIP(domain.Nameserver)
				resp.Answer = resp.Ns
				resp.Extra = []mdns.RR{
					&mdns.A{Hdr: mdns.RR_Header{Name: "ns1." + domain.Domain + ".", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 86400}, A: nsIP},
					&mdns.A{Hdr: mdns.RR_Header{Name: "ns2." + domain.Domain + ".", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 86400}, A: nsIP},
				}
				return
			}

			// Glue records for ns1/ns2.
			if subdomain == "ns1" || subdomain == "ns2" {
				resp.Answer = []mdns.RR{
					&mdns.A{Hdr: mdns.RR_Header{Name: r.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 86400}, A: net.ParseIP(domain.Nameserver)},
				}
				return
			}

			// Bare domain with CNAME alias.
			if subdomain == "" && domain.RootCNAME != "" {
				ips, err := net.LookupIP(domain.RootCNAME)
				if err != nil {
					resp.SetRcode(r, mdns.RcodeNameError)
					return
				}
				resp.Answer = []mdns.RR{}
				for _, ip := range ips {
					if ip.To4() == nil {
						continue
					}
					resp.Answer = append(resp.Answer, &mdns.A{
						Hdr: mdns.RR_Header{Name: r.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
						A:   ip,
					})
				}
				return
			}

			// Encrypted subdomain: decrypt and decode the honey record.
			decrypted, err := crypt.Decrypt(subdomain, []byte(domain.Domain))
			if err != nil {
				resp.SetRcode(r, mdns.RcodeNameError)
				return
			}
			decoded, err := Decode(decrypted)
			if err != nil {
				resp.SetRcode(r, mdns.RcodeNameError)
				return
			}
			log.Printf("resolved %s -> %s (created %s, resolver %s)", name, decoded.IP, decoded.Timestamp, w.RemoteAddr())
			entry.Decoded = &decoded

			if r.Question[0].Qtype != mdns.TypeA {
				resp.SetRcode(r, mdns.RcodeNameError)
				return
			}

			// Enforce TTL: if the record was created too long ago, return NXDOMAIN.
			if decoded.Timestamp.Add(time.Duration(domain.Expiration) * time.Second).Before(time.Now()) {
				resp.SetRcode(r, mdns.RcodeNameError)
				return
			}

			entry.ResolvedIP = true
			resp.Answer = []mdns.RR{
				&mdns.A{
					Hdr: mdns.RR_Header{Name: r.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
					A:   net.IP(decoded.IP.AsSlice()),
				},
			}
			return
		}

		resp.SetRcode(r, mdns.RcodeRefused)
	})

	server := &mdns.Server{Addr: ":53", Net: "udp", Handler: mdns.DefaultServeMux}
	go func() {
		if err := server.ListenAndServe(); err != nil {
			log.Fatal(err)
		}
	}()

	// --- Local file log rotation (hourly) ---
	currentEnd := time.Now().Truncate(time.Hour).Add(time.Hour)

	var logFile *os.File
	var encoder *json.Encoder

	flush := func() {
		if logFile != nil {
			log.Println("rotating log file")
			logFile.Close()
			logFile = nil
			encoder = nil
		}
	}

	for {
		select {
		case <-ctx.Done():
			log.Println("shutting down")
			flush()
			server.Shutdown()
			return nil
		case entry := <-logChan:
			for entry.Timestamp.After(currentEnd) {
				flush()
				currentEnd = currentEnd.Add(time.Hour)
			}
			if logFile == nil {
				start := currentEnd.Add(-time.Hour)
				dayDir := filepath.Join(logDir, start.Format("2006-01-02"))
				if err := os.MkdirAll(dayDir, 0o755); err != nil {
					log.Fatal(err)
				}
				logName := filepath.Join(dayDir, start.Format("15-04-05")+".jsonl")
				log.Printf("starting new log: %s", logName)
				logFile, err = os.Create(logName)
				if err != nil {
					log.Fatal(err)
				}
				encoder = json.NewEncoder(logFile)
			}
			if err := encoder.Encode(entry); err != nil {
				log.Fatal(err)
			}
		}
	}
}
