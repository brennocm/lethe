# 0020. One alert for traffic outside the tunnel while the tunnel is down

- Status: accepted
- Date: 2026-12-04

## Context
Testing the panel on a desktop with no VPN (a session forced into Observe only), every new
connection opened its own CRITICAL NET-001: the dedup key of spec §10.2 is
`(check, iface, dst, dport, proc.exe)`, and a point alert that recurs after its ack opens a new
one. The full-screen alert came back for each connection a browser or a CLI made, faster than
the operator could acknowledge them. The rule that a CRITICAL is never hidden stood, so the
panel could not filter them either.

With TUN-001 open there is no tunnel to leak from: every frame on an egress interface is the
same fact, "traffic leaves bare", already reported by TUN-001. One alert per destination adds
noise, not information.

## Decision
- While a TUN-001 alert is unresolved, NET-001, NET-012 and DNS-001 (the frames counted as
  "outside the tunnel", §16.2 item 3) use the key `(check, iface)`. NET-009 (LAN broadcast) and
  NET-002 (blocked by the guard) are not about the tunnel and keep their keys.
- The grouped alert opens and runs its responses once (in `strict`/`reactive` its first frame
  still engages the panic). Each new destination, up to 1024 per alert, is still journaled as a
  `check.alert` with the alert's ID and no actions, so the log keeps every destination.
- Acknowledged, it absorbs the rest of the outage like a condition, instead of reopening per
  connection. A pause in the traffic does not resolve it while TUN-001 is open (testing on the
  desktop, a 10 s quiet spell resolved it and the next connection brought the full screen
  back); once the tunnel is back it resolves as a point alert, 10 s after its last frame.
- Once TUN-001 resolves, a frame is a leak of its own again, with the full key.
- `status` marks the alert `tunnel_down` with `destinations`; the full-screen alert explains it,
  and the GUI's preflight dialog warns, before forcing a start with no tunnel, that every
  connection will count as outside the tunnel.

## Consequences
- An operator with no VPN sees one full-screen alert per check and interface, not one per
  connection; the counters, "who tried to get out" and the VPN drop test still count every
  occurrence.
- A real leak during a tunnel outage that happens to share the interface is folded into the
  group. It is still in the log with its destination and process; the outage itself is the
  CRITICAL the operator has to act on.
- Past 1024 destinations an alert only counts; the engine's alert cap (`MaxAlerts`) already made
  a flood of destinations count rather than list.
