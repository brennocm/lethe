package daemon

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
	"time"

	"lethe/internal/contracts"
	"lethe/internal/sensors/capture"
	"lethe/internal/sensors/sockdiag"
)

// udpLeak is a classified IPv4/UDP frame from 192.0.2.10:sport to 198.51.100.1:53.
func udpLeak(t *testing.T, sport uint16) capture.Leak {
	t.Helper()
	f := make([]byte, 14+20+8)
	binary.BigEndian.PutUint16(f[12:], 0x0800)
	ip := f[14:]
	ip[0], ip[9] = 0x45, 17
	binary.BigEndian.PutUint16(ip[2:], 28)
	copy(ip[12:16], []byte{192, 0, 2, 10})
	copy(ip[16:20], []byte{198, 51, 100, 1})
	binary.BigEndian.PutUint16(ip[20:], sport)
	binary.BigEndian.PutUint16(ip[22:], 53)
	l := capture.Classify(f, len(f))
	if _, _, _, ok := l.Tuple(); !ok {
		t.Fatalf("frame not classified: %+v", l)
	}
	return l
}

// A stream of leaked packets walks /proc once per tuple and dedup window, not once per packet;
// a new socket not in the snapshot gets a fresh one, at most every snapGap.
func TestNET010_AttributionIsCached(t *testing.T) {
	now := time.Unix(1000, 0)
	takes := 0
	socks := []sockdiag.Sock{{Proto: "udp", Local: netip.MustParseAddrPort("192.0.2.10:4000"), Remote: netip.MustParseAddrPort("198.51.100.1:53"), Inode: 7}}
	a := &attributor{now: func() time.Time { return now }, take: func() ([]sockdiag.Sock, map[uint32]sockdiag.Owner, error) {
		takes++
		return socks, map[uint32]sockdiag.Owner{7: {PID: 42, Exe: "/usr/bin/dig"}, 8: {PID: 43, Exe: "/usr/bin/curl"}}, nil
	}}
	for range 1000 {
		if p := a.Attribute(udpLeak(t, 4000)); p.PID != 42 || p.Confidence != contracts.ConfidenceHigh {
			t.Fatalf("%+v", p)
		}
	}
	if takes != 1 {
		t.Fatalf("%d snapshots for one stream", takes)
	}
	// a socket born after the snapshot: within snapGap no new walk (none), after it one walk
	socks = append(socks, sockdiag.Sock{Proto: "udp", Local: netip.MustParseAddrPort("192.0.2.10:4001"), Remote: netip.MustParseAddrPort("198.51.100.1:53"), Inode: 8})
	now = now.Add(snapGap)
	if p := a.Attribute(udpLeak(t, 4001)); p.PID != 43 || takes != 2 {
		t.Fatalf("new socket: %+v after %d", p, takes)
	}
	now = now.Add(tupleTTL)
	a.Attribute(udpLeak(t, 4000))
	if takes != 3 {
		t.Fatalf("an expired tuple and a stale snapshot: %d", takes)
	}
}

// The events ring keeps the last recentMax events, copying in halves instead of per event.
func TestM7_RecentEventsRing(t *testing.T) {
	d := New(Config{})
	d.mu.Lock()
	defer d.mu.Unlock()
	for i := range 5*recentMax + 3 {
		d.publishLocked(contracts.Event{Seq: uint64(i)})
		if len(d.recent) >= 2*recentMax {
			t.Fatalf("ring grew to %d", len(d.recent))
		}
	}
	r := d.recentLocked()
	if len(r) != recentMax || r[len(r)-1].Seq != 5*recentMax+2 || r[0].Seq != 4*recentMax+3 {
		t.Fatalf("%d %d %d", len(r), r[0].Seq, r[len(r)-1].Seq)
	}
}

// storage.dir made as root (by this daemon, or by an older build) goes to the operator only
// when it holds nothing but lethe's own directories.
func TestM14_StorageHandOverOnlyLethes(t *testing.T) {
	for names, want := range map[string]bool{"": true, "sessions": true, "sessions state": true, "sessions .ssh": false, "notes.txt": false} {
		if got := onlyLethes(strings.Fields(names)); got != want {
			t.Errorf("%q: %v", names, got)
		}
	}
}
