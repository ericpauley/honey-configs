# Honey Configs

Artifact for measuring exploitation of cloud IP address reuse via synthetic DNS
configurations.

## Setup

Requires Go 1.22+. Both binaries share an encryption key:

```bash
export HONEY_KEY=$(openssl rand -hex 16)
```

### Input data

The crawler needs a BGP table (`table.jsonl`, one `{"CIDR":"...","ASN":...}`
per line) and an ASN list (`asns.txt`, one integer per line). Both can be
obtained from the [bgp.tools API](https://bgp.tools/kb/api). See the example
files for format.

## Usage

**DNS server** — listens on UDP :53, logs queries to hourly JSONL files:

```bash
go run ./cmd/dns-server -config config.json -log-dir ./logs
```

**Crawler** — scans cloud IPs and writes results as JSONL to stdout:

```bash
go run ./cmd/crawler \
  -domain example.com \
  -bgp-table table.jsonl \
  -asn-file asns.txt \
  -threads 1000 \
  > results.jsonl
```

**Build a DNS name** (for manual testing):

```bash
go run ./cmd/buildns 203.0.113.4 example.com
```

## Citation

```bibtex
@inproceedings{pauley2026honeyconfigs,
  author    = {Pauley, Eric and Beugin, Yohan and Barford, Paul and Traynor, Patrick and McDaniel, Patrick},
  title     = {Honey Configs: Measuring The Emerging Exploitation of Cloud IP Address Reuse},
  booktitle = {Proceedings of the 2026 ACM Internet Measurement Conference},
  series    = {IMC '26},
  year      = {2026},
  publisher = {ACM},
  address   = {Karlsruhe, Germany},
  doi       = {10.1145/3777912.3809148},
}
```
