package crawler

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/ericpauley/honey-configs/internal/crypt"
	hdns "github.com/ericpauley/honey-configs/internal/dns"
)

// Config holds runtime parameters for the crawler.
type Config struct {
	BGPTablePath string // Path to a JSONL file of BGP prefix/ASN entries.
	ASNFilePath  string // Path to a newline-delimited list of ASN integers.
	Domain       string // The honey domain (e.g. "example.com").
	Threads      int    // Number of parallel scan workers.
	Limit        int    // Max IPs to scan (0 = unlimited).
	UserAgent    string // HTTP User-Agent header.
}

// BGPLine is a single entry from the BGP routing table: a CIDR prefix and its
// origin ASN.
type BGPLine struct {
	CIDR netip.Prefix `json:"CIDR"`
	ASN  int          `json:"ASN"`
}

// ScanQueueEntry is a single IP to be scanned, along with metadata.
type ScanQueueEntry struct {
	IP       netip.Addr `json:"IP"`
	ASN      int        `json:"ASN"`
	Hostname string     `json:"Hostname,omitempty"`
}

// HTTPResponse captures the result of an HTTP or HTTPS probe.
type HTTPResponse struct {
	Status  string      `json:",omitempty"`
	Headers http.Header `json:",omitempty"`
	Body    []byte      `json:",omitempty"`
	Latency float64     `json:",omitempty"`
	Error   string
}

// SSHResponse captures the SSH host key from a probe.
type SSHResponse struct {
	PublicKey []byte
}

// ScanResult is the output of scanning a single IP across all protocols.
type ScanResult struct {
	Timestamp time.Time
	Responses map[string]interface{}
	ScanQueueEntry
}

// Dialer is the net.Dialer used for all outbound scan connections. Callers may
// set LocalAddr to bind to a specific source IP.
var Dialer = &net.Dialer{
	Timeout:   5 * time.Second,
	KeepAlive: 30 * time.Second,
}

// getASNs reads a newline-delimited file of ASN integers.
func getASNs(path string) (map[int]struct{}, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("opening ASN file: %w", err)
	}
	defer f.Close()
	asns := make(map[int]struct{})
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		asn, err := strconv.Atoi(line)
		if err != nil {
			return nil, fmt.Errorf("parsing ASN %q: %w", line, err)
		}
		asns[asn] = struct{}{}
	}
	return asns, scanner.Err()
}

// GetBGPData reads the BGP table and filters to prefixes matching the ASN list.
// Prefixes larger than /24 are broken into /24 blocks.
func GetBGPData(cfg Config) ([]BGPLine, error) {
	asns, err := getASNs(cfg.ASNFilePath)
	if err != nil {
		return nil, err
	}

	f, err := os.Open(cfg.BGPTablePath)
	if err != nil {
		return nil, fmt.Errorf("opening BGP table: %w", err)
	}
	defer f.Close()

	seen := make(map[netip.Prefix]struct{})
	var result []BGPLine
	totalIPs := 0

	decoder := json.NewDecoder(f)
	for {
		var line BGPLine
		if err := decoder.Decode(&line); err != nil {
			if err == io.EOF {
				break
			}
			return nil, err
		}
		if _, ok := asns[line.ASN]; !ok {
			continue
		}
		totalIPs += 1 << (32 - line.CIDR.Bits())
		for _, prefix := range get24s(line.CIDR) {
			if _, ok := seen[prefix]; ok {
				continue
			}
			seen[prefix] = struct{}{}
			result = append(result, BGPLine{CIDR: prefix, ASN: line.ASN})
		}
	}
	log.Printf("loaded %d /24 prefixes covering %d IPs", len(result), totalIPs)
	return result, nil
}

func addIPs(addr netip.Addr, n int) netip.Addr {
	a := addr.As4()
	v := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
	v += uint32(n)
	a[0] = byte(v >> 24)
	a[1] = byte((v >> 16) & 0xff)
	a[2] = byte((v >> 8) & 0xff)
	a[3] = byte(v & 0xff)
	return netip.AddrFrom4(a)
}

func get24s(prefix netip.Prefix) []netip.Prefix {
	if prefix.Bits() > 24 {
		return []netip.Prefix{prefix}
	}
	var out []netip.Prefix
	addr := prefix.Addr()
	for prefix.Contains(addr) {
		out = append(out, netip.PrefixFrom(addr, 24))
		addr = addIPs(addr, 256)
	}
	return out
}

// GetIPChan returns a channel that emits randomised scan targets from BGP data.
func GetIPChan(data []BGPLine, limit int) chan ScanQueueEntry {
	c := make(chan ScanQueueEntry)
	go func() {
		defer close(c)
		offsets := make([]int, 256)
		for i := range offsets {
			offsets[i] = i
		}
		rand.Shuffle(len(offsets), func(i, j int) { offsets[i], offsets[j] = offsets[j], offsets[i] })

		emitted := 0
		for _, offset := range offsets {
			rand.Shuffle(len(data), func(i, j int) { data[i], data[j] = data[j], data[i] })
			for _, line := range data {
				ip := addIPs(line.CIDR.Addr(), offset%256)
				if !line.CIDR.Contains(ip) {
					continue
				}
				c <- ScanQueueEntry{IP: ip, ASN: line.ASN}
				emitted++
				if emitted%10000 == 0 {
					log.Printf("emitted %d IPs", emitted)
				}
				if limit > 0 && emitted >= limit {
					return
				}
			}
		}
	}()
	return c
}

// ReadExistingIPChan reads a JSONL file of ScanQueueEntry and emits them on a
// channel for re-scanning.
func ReadExistingIPChan(path string) chan ScanQueueEntry {
	c := make(chan ScanQueueEntry)
	go func() {
		defer close(c)
		f, err := os.Open(path)
		if err != nil {
			log.Fatal(err)
		}
		defer f.Close()
		emitted := 0
		decoder := json.NewDecoder(f)
		for {
			var entry ScanQueueEntry
			if err := decoder.Decode(&entry); err != nil {
				if err == io.EOF {
					break
				}
				log.Fatal(err)
			}
			c <- entry
			emitted++
			if emitted%10000 == 0 {
				log.Printf("read %d entries", emitted)
			}
		}
	}()
	return c
}

// scanSSH probes a single IP on port 22 and returns the host key.
func scanSSH(ctx context.Context, ip netip.Addr) chan interface{} {
	c := make(chan interface{})
	go func() {
		defer close(c)
		conn, err := Dialer.DialContext(ctx, "tcp", ip.String()+":22")
		if err != nil || conn == nil {
			return
		}
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		ssh.NewClientConn(conn, ip.String(), &ssh.ClientConfig{
			HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
				c <- SSHResponse{PublicKey: key.Marshal()}
				return errors.New("abort SSH")
			},
			Timeout: 5 * time.Second,
		})
	}()
	return c
}

// ProcessQueueEntry scans a single IP with HTTP, HTTPS, and SSH. It generates
// a honey DNS hostname on the fly if one is not already set.
func ProcessQueueEntry(ctx context.Context, entry ScanQueueEntry, domain, userAgent string) (*ScanResult, error) {
	if entry.Hostname == "" {
		data := hdns.RecordData{Timestamp: time.Now(), IP: entry.IP}
		encoded, err := crypt.Encrypt(hdns.Encode(data), []byte(domain))
		if err != nil {
			return nil, err
		}
		entry.Hostname = encoded + "." + domain
	}

	result := ScanResult{
		ScanQueueEntry: entry,
		Timestamp:      time.Now(),
		Responses:      make(map[string]interface{}),
	}

	transport := &http.Transport{
		DialContext: Dialer.DialContext,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         result.Hostname,
		},
		TLSHandshakeTimeout:   60 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
	}

	futures := make(map[string]chan interface{})

	for _, proto := range []string{"http", "https"} {
		ch := make(chan interface{})
		futures[proto] = ch
		go func(proto string, ch chan interface{}) {
			defer close(ch)
			subctx, cancel := context.WithTimeout(ctx, 60*time.Second)
			defer cancel()

			req, err := http.NewRequestWithContext(subctx, "GET", proto+"://"+entry.IP.String(), nil)
			if err != nil {
				ch <- HTTPResponse{Error: err.Error()}
				return
			}
			req.Host = result.Hostname
			req.Header.Set("User-Agent", userAgent)

			resp := HTTPResponse{}
			start := time.Now()
			httpResp, err := transport.RoundTrip(req)
			resp.Latency = time.Since(start).Seconds()
			if err != nil {
				resp.Error = err.Error()
				if strings.HasPrefix(resp.Error, "dial tcp") {
					return // host unreachable, don't emit
				}
				ch <- resp
				return
			}
			resp.Status = httpResp.Status
			resp.Headers = httpResp.Header
			if httpResp.Body != nil {
				resp.Body, err = io.ReadAll(httpResp.Body)
				httpResp.Body.Close()
				if err != nil {
					resp.Error = err.Error()
				}
			}
			ch <- resp
		}(proto, ch)
	}

	futures["ssh"] = scanSSH(ctx, entry.IP)

	for proto, future := range futures {
		if r, ok := <-future; ok {
			result.Responses[proto] = r
		}
	}
	return &result, nil
}

// ScanIPs reads from inChan and scans each IP in parallel using the given
// number of worker goroutines. Results are emitted on the returned channel.
func ScanIPs(inChan chan ScanQueueEntry, cfg Config) chan ScanResult {
	outChan := make(chan ScanResult)
	var wg sync.WaitGroup
	for i := 0; i < cfg.Threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for entry := range inChan {
				result, err := ProcessQueueEntry(context.Background(), entry, cfg.Domain, cfg.UserAgent)
				if err != nil {
					log.Println(err)
					continue
				}
				if result != nil {
					outChan <- *result
				}
			}
		}()
	}
	go func() {
		wg.Wait()
		close(outChan)
	}()
	return outChan
}
