package geoip

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// CountryDataset maps ISO-2 country code -> aggregated IPv4 & IPv6 prefixes.
type CountryDataset struct {
	GeneratedAt time.Time                 `json:"generated_at"`
	Source      string                    `json:"source"`
	Countries   map[string][]netip.Prefix `json:"countries"`
	TotalV4     int                       `json:"total_v4"`
	TotalV6     int                       `json:"total_v6"`
}

// Official RIR delegated extended stats endpoints (free, authoritative, zero API keys).
var DefaultRIRURLs = map[string]string{
	"arin":    "https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest",
	"ripencc": "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest",
	"apnic":   "https://ftp.apnic.net/pub/stats/apnic/delegated-apnic-extended-latest",
	"lacnic":  "https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-extended-latest",
	"afrinic": "https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-extended-latest",
}

// ParseRIRDelegated parses an RIR delegated-*-extended-latest stream into per-country prefixes.
// Format: registry|cc|type|start|value|date|status[|extensions...]
func ParseRIRDelegated(r io.Reader, into map[string][]netip.Prefix) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, "|")
		if len(parts) < 7 {
			continue
		}
		cc := strings.ToUpper(strings.TrimSpace(parts[1]))
		recType := parts[2]
		startStr := parts[3]
		valStr := parts[4]
		status := parts[6]

		if len(cc) != 2 || (status != "allocated" && status != "assigned") {
			continue
		}
		if _, ok := CountryID(cc); !ok {
			continue
		}

		switch recType {
		case "ipv4":
			ip, err := netip.ParseAddr(startStr)
			if err != nil || !ip.Is4() {
				continue
			}
			cnt, err := strconv.ParseUint(valStr, 10, 64)
			if err != nil || cnt == 0 {
				continue
			}
			into[cc] = append(into[cc], IPv4RangeToCIDRs(ip, cnt)...)
		case "ipv6":
			ip, err := netip.ParseAddr(startStr)
			if err != nil || !ip.Is6() {
				continue
			}
			bitsLen, err := strconv.Atoi(valStr)
			if err != nil || bitsLen <= 0 || bitsLen > 128 {
				continue
			}
			into[cc] = append(into[cc], netip.PrefixFrom(ip, bitsLen).Masked())
		}
	}
	return sc.Err()
}

// ParseCIDRZone parses a plain-text newline-delimited CIDR zone file (e.g., IPdeny .zone).
func ParseCIDRZone(r io.Reader) ([]netip.Prefix, error) {
	var out []netip.Prefix
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		pfx, err := netip.ParsePrefix(line)
		if err != nil || pfx.Bits() <= 0 {
			continue
		}
		out = append(out, pfx.Masked())
	}
	return out, sc.Err()
}

// FetchRIRDataset downloads all 5 official RIR delegated files and aggregates their CIDRs.
func FetchRIRDataset(ctx context.Context, client *http.Client, urls map[string]string) (*CountryDataset, error) {
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	}
	if len(urls) == 0 {
		urls = DefaultRIRURLs
	}
	raw := make(map[string][]netip.Prefix, 220)
	succeeded := 0
	var lastErr error
	for name, u := range urls {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("User-Agent", "wp-local-waf/1.0 (country-geo-updater)")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("fetch %s: %w", name, err)
			continue
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			lastErr = fmt.Errorf("fetch %s: HTTP %d", name, resp.StatusCode)
			continue
		}
		err = ParseRIRDelegated(resp.Body, raw)
		_ = resp.Body.Close()
		if err != nil {
			lastErr = fmt.Errorf("parse %s: %w", name, err)
			continue
		}
		succeeded++
	}
	if succeeded == 0 {
		return nil, fmt.Errorf("all RIR feeds failed (last error: %w)", lastErr)
	}
	return BuildAggregatedDataset("rir-delegated", raw), nil
}

// FetchIPdenySelected downloads aggregated IPv4 & IPv6 zones from ipdeny.com for the requested
// ISO-2 country codes (fast incremental option when only blocking specific countries).
func FetchIPdenySelected(ctx context.Context, client *http.Client, countries []string, baseURL string) (*CountryDataset, error) {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	if baseURL == "" {
		baseURL = "https://www.ipdeny.com"
	}
	baseURL = strings.TrimRight(baseURL, "/")
	raw := make(map[string][]netip.Prefix, len(countries))

	for _, cc := range countries {
		ccUpper := strings.ToUpper(strings.TrimSpace(cc))
		ccLower := strings.ToLower(ccUpper)
		if _, ok := CountryID(ccUpper); !ok {
			continue
		}
		endpoints := []string{
			fmt.Sprintf("%s/ipblocks/data/aggregated/%s-aggregated.zone", baseURL, ccLower),
			fmt.Sprintf("%s/ipv6/ipblocks/data/aggregated/%s-aggregated.zone", baseURL, ccLower),
		}
		for _, ep := range endpoints {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, ep, nil)
			if err != nil {
				continue
			}
			req.Header.Set("User-Agent", "wp-local-waf/1.0")
			resp, err := client.Do(req)
			if err != nil {
				continue
			}
			if resp.StatusCode == http.StatusOK {
				pfxs, err := ParseCIDRZone(resp.Body)
				if err == nil {
					raw[ccUpper] = append(raw[ccUpper], pfxs...)
				}
			}
			_ = resp.Body.Close()
		}
	}
	return BuildAggregatedDataset("ipdeny-aggregated", raw), nil
}

// LoadFromCustomDir loads local `<cc>.zone` or `<cc>-aggregated.zone` files from a directory
// (useful for air-gapped hosts and deterministic local testing).
func LoadFromCustomDir(dir string) (*CountryDataset, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	raw := make(map[string][]netip.Prefix)
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := strings.ToLower(ent.Name())
		if !strings.HasSuffix(name, ".zone") && !strings.HasSuffix(name, ".cidr") {
			continue
		}
		cc := strings.ToUpper(name[:2])
		if _, ok := CountryID(cc); !ok {
			continue
		}
		f, err := os.Open(filepath.Join(dir, ent.Name()))
		if err != nil {
			continue
		}
		pfxs, err := ParseCIDRZone(f)
		_ = f.Close()
		if err == nil && len(pfxs) > 0 {
			raw[cc] = append(raw[cc], pfxs...)
		}
	}
	return BuildAggregatedDataset("local-dir", raw), nil
}

// BuildAggregatedDataset aggregates all IPv4 and IPv6 prefixes per country.
func BuildAggregatedDataset(source string, raw map[string][]netip.Prefix) *CountryDataset {
	ds := &CountryDataset{
		GeneratedAt: time.Now().UTC(),
		Source:      source,
		Countries:   make(map[string][]netip.Prefix, len(raw)),
	}
	for cc, list := range raw {
		var v4, v6 []netip.Prefix
		for _, p := range list {
			if !p.IsValid() || p.Bits() <= 0 {
				continue
			}
			if p.Addr().Is4() {
				v4 = append(v4, p)
			} else if p.Addr().Is6() {
				v6 = append(v6, p)
			}
		}
		agg4 := AggregateIPv4(v4)
		agg6 := AggregateIPv6(v6)
		if len(agg4)+len(agg6) == 0 {
			continue
		}
		combined := make([]netip.Prefix, 0, len(agg4)+len(agg6))
		combined = append(combined, agg4...)
		combined = append(combined, agg6...)
		ds.Countries[cc] = combined
		ds.TotalV4 += len(agg4)
		ds.TotalV6 += len(agg6)
	}
	return ds
}

// ValidateSanity ensures a newly downloaded dataset didn't get silently corrupted or truncated.
func ValidateSanity(prev, next *CountryDataset, maxDropPercent int) error {
	if next == nil || (next.TotalV4+next.TotalV6) == 0 {
		return fmt.Errorf("sanity check failed: dataset is empty")
	}
	if prev == nil || (prev.TotalV4+prev.TotalV6) == 0 {
		return nil // first load
	}
	if maxDropPercent <= 0 || maxDropPercent >= 100 {
		maxDropPercent = 50
	}
	prevTotal := prev.TotalV4 + prev.TotalV6
	nextTotal := next.TotalV4 + next.TotalV6
	if prevTotal > 20 {
		dropPct := float64(prevTotal-nextTotal) * 100.0 / float64(prevTotal)
		if dropPct > float64(maxDropPercent) {
			return fmt.Errorf("sanity guard rejected update: total prefixes dropped by %.1f%% (%d -> %d, max allowed %d%%)",
				dropPct, prevTotal, nextTotal, maxDropPercent)
		}
	}
	return nil
}

// SaveSnapshot persists a gzip-compressed dataset snapshot to disk for instant recovery & rollback.
func SaveSnapshot(dir string, ds *CountryDataset) (string, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", err
	}
	path := filepath.Join(dir, fmt.Sprintf("geo-%s.json.gz", time.Now().UTC().Format("20060102-150405")))
	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return "", err
	}
	gz := gzip.NewWriter(f)
	if err := json.NewEncoder(gz).Encode(ds); err != nil {
		_ = gz.Close()
		_ = f.Close()
		_ = os.Remove(tmp)
		return "", err
	}
	if err := gz.Close(); err != nil {
		_ = f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, path); err != nil {
		return "", err
	}
	pruneOldSnapshots(dir, 5)
	return path, nil
}

// LoadSnapshot reads a gzip-compressed dataset snapshot from disk.
func LoadSnapshot(path string) (*CountryDataset, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	var ds CountryDataset
	if err := json.NewDecoder(gz).Decode(&ds); err != nil {
		return nil, err
	}
	return &ds, nil
}

func pruneOldSnapshots(dir string, keep int) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	var snaps []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), "geo-") && strings.HasSuffix(e.Name(), ".json.gz") {
			snaps = append(snaps, filepath.Join(dir, e.Name()))
		}
	}
	if len(snaps) <= keep {
		return
	}
	for _, p := range snaps[:len(snaps)-keep] {
		_ = os.Remove(p)
	}
}
