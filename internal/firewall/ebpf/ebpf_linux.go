//go:build linux

package ebpf

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	ciliumebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	"github.com/modestpharaoh/wp-local-waf/internal/config"
	"github.com/modestpharaoh/wp-local-waf/internal/firewall"
	"github.com/modestpharaoh/wp-local-waf/internal/geoip"
)

const (
	statPassed     uint32 = 0
	statDropGeo    uint32 = 1
	statDropBan    uint32 = 2
	statDropRate   uint32 = 3
	statDropOrigin uint32 = 4
	statAllowlist  uint32 = 5
	statMax        uint32 = 6
)

// Engine implements firewall.Engine using real Linux eBPF XDP (native or generic) or TCX ingress.
type Engine struct {
	mu          sync.Mutex
	backendType firewall.BackendType
	ifaceName   string
	ports       []uint16
	objs        bpfObjects
	attachedLnk link.Link
	cfg         bpfWafConfig
	geoV4Count  int
	geoV6Count  int
	allowCount  int
	banCount    int
	logger      *slog.Logger
	closed      bool
}

// New attaches the compiled eBPF/XDP or TCX program to the target network interface.
// mode must be one of BackendXDPNative, BackendXDPGeneric, or BackendTC.
func New(mode firewall.BackendType, cfg config.KernelFilterConfig, logger *slog.Logger) (*Engine, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		// On kernels >= 5.11 memlock is cgroup-accounted; log warning and proceed.
		logger.Debug("rlimit.RemoveMemlock returned non-fatal error", "err", err)
	}

	iface, err := net.InterfaceByName(cfg.Interface)
	if err != nil {
		return nil, fmt.Errorf("lookup interface %q: %w", cfg.Interface, err)
	}

	var objs bpfObjects
	if err := loadBpfObjects(&objs, nil); err != nil {
		return nil, fmt.Errorf("load eBPF objects into kernel: %w", err)
	}

	e := &Engine{
		backendType: mode,
		ifaceName:   cfg.Interface,
		ports:       append([]uint16(nil), cfg.ProtectedPorts...),
		objs:        objs,
		logger:      logger,
	}

	// Build initial port-scoped kernel config (SSH port 22 exempt by default).
	e.cfg = bpfWafConfig{
		Enabled:       1,
		RlEnabled:     boolU8(cfg.L4RateLimit.Enabled),
		RlPps:         cfg.L4RateLimit.PPSPerIP,
		RlBurst:       cfg.L4RateLimit.Burst,
		NumPorts:      uint32(len(cfg.ProtectedPorts)),
		BlockAllPorts: boolU8(cfg.BlockAllPorts),
		ExemptSsh:     boolU8(cfg.ExemptSSH),
	}
	for i, p := range cfg.ProtectedPorts {
		if i >= len(e.cfg.ProtectedPorts) {
			break
		}
		e.cfg.ProtectedPorts[i] = hostToNet16(p)
	}
	if err := e.writeConfigLocked(); err != nil {
		_ = objs.Close()
		return nil, fmt.Errorf("write initial eBPF config: %w", err)
	}

	// Attach program to interface according to requested tier.
	var lnk link.Link
	switch mode {
	case firewall.BackendXDPNative:
		lnk, err = link.AttachXDP(link.XDPOptions{
			Program:   objs.XdpWpWaf,
			Interface: iface.Index,
			Flags:     link.XDPDriverMode,
		})
	case firewall.BackendXDPGeneric:
		lnk, err = link.AttachXDP(link.XDPOptions{
			Program:   objs.XdpWpWaf,
			Interface: iface.Index,
			Flags:     link.XDPGenericMode,
		})
	case firewall.BackendTC:
		lnk, err = link.AttachTCX(link.TCXOptions{
			Program:   objs.TcWpWaf,
			Interface: iface.Index,
			Attach:    ciliumebpf.AttachTCXIngress,
		})
	default:
		_ = objs.Close()
		return nil, fmt.Errorf("unsupported eBPF attach mode %q", mode)
	}
	if err != nil {
		_ = objs.Close()
		return nil, fmt.Errorf("attach %s on %s: %w", mode, cfg.Interface, err)
	}
	e.attachedLnk = lnk
	logger.Info("attached kernel eBPF packet filter",
		"backend", mode, "interface", cfg.Interface, "protected_ports", cfg.ProtectedPorts)
	return e, nil
}

// InspectEmbeddedSpec validates that the embedded BPF ELF binary parses cleanly with all
// expected maps and programs (usable in unprivileged unit tests and CLI diagnostics).
func InspectEmbeddedSpec() (*ciliumebpf.CollectionSpec, error) {
	return loadBpf()
}

func (e *Engine) Type() firewall.BackendType { return e.backendType }

func (e *Engine) SetEnabled(enabled bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.cfg.Enabled = boolU8(enabled)
	return e.writeConfigLocked()
}

func (e *Engine) SetOriginLock(originLockOnly bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.cfg.OriginLockOnly = boolU8(originLockOnly)
	return e.writeConfigLocked()
}

func (e *Engine) SetPortScope(blockAllPorts, exemptSSH bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.cfg.BlockAllPorts = boolU8(blockAllPorts)
	e.cfg.ExemptSsh = boolU8(exemptSSH)
	return e.writeConfigLocked()
}

func (e *Engine) SetGeoMode(mode firewall.GeoMode) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.cfg.GeoMode = uint8(mode)
	return e.writeConfigLocked()
}

// SyncGeoPrefixes performs a zero-downtime double-buffered atomic swap:
// 1) Clear and populate the INACTIVE geo_v4_{next} / geo_v6_{next} LPM_TRIE maps completely.
// 2) Flip cfg.ActiveGeoSlot atomically in cfg_map so packets switch instantaneously.
// 3) Clear the old inactive maps to reclaim kernel memory.
func (e *Engine) SyncGeoPrefixes(ctx context.Context, prefixes []firewall.GeoPrefix) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	nextSlot := uint32(1)
	if e.cfg.ActiveGeoSlot == 1 {
		nextSlot = 0
	}

	var targetV4, targetV6, oldV4, oldV6 *ciliumebpf.Map
	if nextSlot == 0 {
		targetV4, targetV6 = e.objs.GeoV40, e.objs.GeoV60
		oldV4, oldV6 = e.objs.GeoV41, e.objs.GeoV61
	} else {
		targetV4, targetV6 = e.objs.GeoV41, e.objs.GeoV61
		oldV4, oldV6 = e.objs.GeoV40, e.objs.GeoV60
	}

	// Ensure inactive slot is clean before populating.
	clearLPMV4(targetV4)
	clearLPMV6(targetV6)

	v4Count, v6Count := 0, 0
	for _, gp := range prefixes {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		p := gp.Prefix.Masked()
		cc := gp.CountryID
		if p.Addr().Is4() {
			k := lpmKeyV4(p)
			if err := targetV4.Put(&k, &cc); err == nil {
				v4Count++
			}
		} else if p.Addr().Is6() {
			k := lpmKeyV6(p)
			if err := targetV6.Put(&k, &cc); err == nil {
				v6Count++
			}
		}
	}

	// Atomic slot flip in cfg_map!
	e.cfg.ActiveGeoSlot = nextSlot
	if err := e.writeConfigLocked(); err != nil {
		return fmt.Errorf("flip active_geo_slot: %w", err)
	}
	e.geoV4Count = v4Count
	e.geoV6Count = v6Count

	// Drain old slot after flip.
	clearLPMV4(oldV4)
	clearLPMV6(oldV6)
	return nil
}

// SetCountryActions updates the 256-entry O(1) geo_action_map array without rebuilding any LPM trie.
func (e *Engine) SetCountryActions(actions map[uint16]firewall.GeoAction) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	for i := uint32(0); i < 256; i++ {
		val := uint8(firewall.GeoActionPass)
		if act, ok := actions[uint16(i)]; ok {
			val = uint8(act)
		}
		if err := e.objs.GeoActionMap.Put(&i, &val); err != nil {
			return fmt.Errorf("update geo_action_map[%d]: %w", i, err)
		}
	}
	return nil
}

func (e *Engine) SyncAllowlist(prefixes []netip.Prefix) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	clearLPMV4(e.objs.AllowV4)
	clearLPMV6(e.objs.AllowV6)
	one := uint8(1)
	cnt := 0
	for _, p := range prefixes {
		p = p.Masked()
		if p.Addr().Is4() {
			k := lpmKeyV4(p)
			if err := e.objs.AllowV4.Put(&k, &one); err == nil {
				cnt++
			}
		} else if p.Addr().Is6() {
			k := lpmKeyV6(p)
			if err := e.objs.AllowV6.Put(&k, &one); err == nil {
				cnt++
			}
		}
	}
	e.allowCount = cnt
	return nil
}

func (e *Engine) UpsertBan(ip netip.Addr, ttl time.Duration, reasonID uint32) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	ip = ip.Unmap()
	entry := bpfBanEntry{
		ExpiresNs: monotonicDeadline(ttl),
		ReasonId:  reasonID,
	}
	if ip.Is4() {
		k := ip4ToNetU32(ip)
		if err := e.objs.BanV4.Put(&k, &entry); err != nil {
			return err
		}
	} else if ip.Is6() {
		k := ip.As16()
		if err := e.objs.BanV6.Put(&k, &entry); err != nil {
			return err
		}
	}
	e.banCount++
	return nil
}

func (e *Engine) RemoveBan(ip netip.Addr) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	ip = ip.Unmap()
	if ip.Is4() {
		k := ip4ToNetU32(ip)
		_ = e.objs.BanV4.Delete(&k)
	} else if ip.Is6() {
		k := ip.As16()
		_ = e.objs.BanV6.Delete(&k)
	}
	if e.banCount > 0 {
		e.banCount--
	}
	return nil
}

func (e *Engine) SyncBans(bans map[netip.Addr]time.Duration) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	clearBanV4(e.objs.BanV4)
	clearBanV6(e.objs.BanV6)
	cnt := 0
	for ip, ttl := range bans {
		ip = ip.Unmap()
		entry := bpfBanEntry{
			ExpiresNs: monotonicDeadline(ttl),
			ReasonId:  2,
		}
		if ip.Is4() {
			k := ip4ToNetU32(ip)
			if e.objs.BanV4.Put(&k, &entry) == nil {
				cnt++
			}
		} else if ip.Is6() {
			k := ip.As16()
			if e.objs.BanV6.Put(&k, &entry) == nil {
				cnt++
			}
		}
	}
	e.banCount = cnt
	return nil
}

func (e *Engine) Stats() firewall.Stats {
	e.mu.Lock()
	defer e.mu.Unlock()

	st := firewall.Stats{
		Backend:        e.backendType,
		Interface:      e.ifaceName,
		Attached:       !e.closed && e.attachedLnk != nil,
		OriginLockOnly: e.cfg.OriginLockOnly != 0,
		ProtectedPorts: e.ports,
		BlockAllPorts:  e.cfg.BlockAllPorts != 0,
		ExemptSSH:      e.cfg.ExemptSsh != 0,
		ActiveGeoSlot:  e.cfg.ActiveGeoSlot,
		GeoPrefixesV4:  e.geoV4Count,
		GeoPrefixesV6:  e.geoV6Count,
		AllowlistCount: e.allowCount,
		BanlistCount:   e.banCount,
	}

	if e.closed {
		return st
	}

	for idx := uint32(0); idx < statMax; idx++ {
		var perCPU []bpfStatsCounter
		if err := e.objs.StatsMap.Lookup(&idx, &perCPU); err != nil {
			continue
		}
		var pkts, bytesTotal uint64
		for _, c := range perCPU {
			pkts += c.Packets
			bytesTotal += c.Bytes
		}
		switch idx {
		case statPassed, statAllowlist:
			st.PacketsPassed += pkts
		case statDropGeo:
			st.PacketsDroppedGeo += pkts
			st.BytesDroppedTotal += bytesTotal
		case statDropBan:
			st.PacketsDroppedBan += pkts
			st.BytesDroppedTotal += bytesTotal
		case statDropRate:
			st.PacketsDroppedRate += pkts
			st.BytesDroppedTotal += bytesTotal
		case statDropOrigin:
			st.PacketsDroppedOrig += pkts
			st.BytesDroppedTotal += bytesTotal
		}
	}
	return st
}

// StartTelemetry reads sampled drop events from the kernel BPF_MAP_TYPE_RINGBUF.
func (e *Engine) StartTelemetry(ctx context.Context, onEvent func(firewall.KernelDropEvent)) {
	rd, err := ringbuf.NewReader(e.objs.DropEvents)
	if err != nil {
		e.logger.Warn("failed to open eBPF ringbuf reader", "err", err)
		return
	}
	go func() {
		<-ctx.Done()
		_ = rd.Close()
	}()

	for {
		rec, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) || ctx.Err() != nil {
				return
			}
			continue
		}
		var raw bpfDropEvent
		if err := binary.Read(bytes.NewReader(rec.RawSample), binary.NativeEndian, &raw); err != nil {
			continue
		}
		var srcIP string
		if raw.IsV6 != 0 {
			srcIP = netip.AddrFrom16(raw.SrcIp).String()
		} else {
			var b4 [4]byte
			copy(b4[:], raw.SrcIp[:4])
			srcIP = netip.AddrFrom4(b4).String()
		}
		cc, _ := geoip.CountryCode(raw.CountryId)
		onEvent(firewall.KernelDropEvent{
			Timestamp:   time.Now().UTC(),
			SrcIP:       srcIP,
			DstPort:     raw.DstPort,
			CountryID:   raw.CountryId,
			CountryCode: cc,
			Reason:      dropReasonString(raw.Reason),
		})
	}
}

func (e *Engine) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil
	}
	e.closed = true
	var errs []error
	if e.attachedLnk != nil {
		if err := e.attachedLnk.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if err := e.objs.Close(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (e *Engine) writeConfigLocked() error {
	zero := uint32(0)
	return e.objs.CfgMap.Put(&zero, &e.cfg)
}

func lpmKeyV4(p netip.Prefix) bpfLpmKeyV4 {
	return bpfLpmKeyV4{
		Prefixlen: uint32(p.Bits()),
		Addr:      ip4ToNetU32(p.Addr()),
	}
}

func lpmKeyV6(p netip.Prefix) bpfLpmKeyV6 {
	return bpfLpmKeyV6{
		Prefixlen: uint32(p.Bits()),
		Addr:      p.Addr().As16(),
	}
}

func ip4ToNetU32(ip netip.Addr) uint32 {
	b := ip.As4()
	return binary.NativeEndian.Uint32(b[:])
}

func hostToNet16(v uint16) uint16 {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return binary.NativeEndian.Uint16(b[:])
}

func monotonicDeadline(ttl time.Duration) uint64 {
	if ttl <= 0 {
		return 0 // permanent ban
	}
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0
	}
	return uint64(ts.Sec)*1_000_000_000 + uint64(ts.Nsec) + uint64(ttl.Nanoseconds())
}

func clearLPMV4(m *ciliumebpf.Map) {
	var keys []bpfLpmKeyV4
	var k bpfLpmKeyV4
	v := make([]byte, m.ValueSize())
	it := m.Iterate()
	for it.Next(&k, &v) {
		keys = append(keys, k)
	}
	for i := range keys {
		_ = m.Delete(&keys[i])
	}
}

func clearLPMV6(m *ciliumebpf.Map) {
	var keys []bpfLpmKeyV6
	var k bpfLpmKeyV6
	v := make([]byte, m.ValueSize())
	it := m.Iterate()
	for it.Next(&k, &v) {
		keys = append(keys, k)
	}
	for i := range keys {
		_ = m.Delete(&keys[i])
	}
}

func clearBanV4(m *ciliumebpf.Map) {
	var keys []uint32
	var k uint32
	var v bpfBanEntry
	it := m.Iterate()
	for it.Next(&k, &v) {
		keys = append(keys, k)
	}
	for i := range keys {
		_ = m.Delete(&keys[i])
	}
}

func clearBanV6(m *ciliumebpf.Map) {
	var keys [][16]uint8
	var k [16]uint8
	var v bpfBanEntry
	it := m.Iterate()
	for it.Next(&k, &v) {
		keys = append(keys, k)
	}
	for i := range keys {
		_ = m.Delete(&keys[i])
	}
}

func boolU8(b bool) uint8 {
	if b {
		return 1
	}
	return 0
}

func dropReasonString(code uint8) string {
	switch code {
	case 1:
		return "XDP-GEO-BLOCK"
	case 2:
		return "XDP-IP-BAN"
	case 3:
		return "XDP-L4-RATELIMIT"
	case 4:
		return "XDP-ORIGIN-LOCK"
	default:
		return "XDP-DROP"
	}
}
