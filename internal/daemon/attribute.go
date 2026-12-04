package daemon

import (
	"sync"
	"time"

	"lethe/internal/contracts"
	"lethe/internal/sensors/capture"
	"lethe/internal/sensors/sockdiag"
)

const (
	// tupleTTL is how long a packet's 5-tuple keeps the process found for it: the engine's
	// dedup window, so a stream within one alert is attributed once.
	tupleTTL = 5 * time.Second
	// snapFresh is how long a socket/process snapshot answers a new tuple before it is taken
	// again; a tuple not found exactly (high) in it gets a fresh one, no more than every snapGap.
	snapFresh = time.Second
	snapGap   = 100 * time.Millisecond
	// maxTuples bounds the cache; when full it starts over.
	maxTuples = 4096
)

// attributor finds the process behind a leaked packet (NET-010) without walking /proc for every
// packet: with no tunnel up every packet is a leak, and Owners reads every fd of every process.
type attributor struct {
	now  func() time.Time
	take func() ([]sockdiag.Sock, map[uint32]sockdiag.Owner, error)

	mu     sync.Mutex
	socks  []sockdiag.Sock
	owners map[uint32]sockdiag.Owner
	at     time.Time // when the snapshot was taken (zero = none)
	tuples map[string]attributed
}

type attributed struct {
	p  contracts.Proc
	at time.Time
}

func newAttributor(now func() time.Time, procRoot string) *attributor {
	return &attributor{now: now, take: func() ([]sockdiag.Sock, map[uint32]sockdiag.Owner, error) {
		socks, err := sockdiag.Dump()
		if err != nil {
			return nil, nil, err
		}
		owners, _ := sockdiag.Owners(procRoot)
		return socks, owners, nil
	}}
}

// Attribute is sockdiag.Attribute over a cached snapshot. Safe for concurrent use (one
// capture goroutine per interface).
func (a *attributor) Attribute(l capture.Leak) contracts.Proc {
	proto, src, dst, ok := l.Tuple()
	if !ok {
		return contracts.Proc{}
	}
	key := proto + "|" + src.String() + "|" + dst.String()
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	if c, hit := a.tuples[key]; hit && now.Sub(c.at) < tupleTTL && now.Sub(c.at) >= 0 {
		return c.p
	}
	fresh := !a.at.IsZero() && now.Sub(a.at) < snapFresh
	var p contracts.Proc
	if fresh {
		p = sockdiag.Attribute(a.socks, a.owners, proto, src, dst)
	}
	// a new socket may be younger than the snapshot: not found exactly, take a new one, but
	// not more than every snapGap (a scan of many tuples must not walk /proc per packet)
	if !fresh || (p.Confidence != contracts.ConfidenceHigh && now.Sub(a.at) >= snapGap) {
		socks, owners, err := a.take()
		if err != nil {
			return contracts.Proc{Confidence: contracts.ConfidenceNone} // not cached: try again next packet
		}
		a.socks, a.owners, a.at = socks, owners, now
		p = sockdiag.Attribute(socks, owners, proto, src, dst)
	}
	if a.tuples == nil || len(a.tuples) >= maxTuples {
		a.tuples = map[string]attributed{}
	}
	a.tuples[key] = attributed{p: p, at: now}
	return p
}
