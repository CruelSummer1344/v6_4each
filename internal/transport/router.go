package transport

import (
	"math"
	"sort"
	"sync"
	"time"

	"v6_4each/internal/core"
)

const (
	routerLSATTL            = 45 * time.Second
	routerReverseHintTTL    = 30 * time.Second
	routerFailedHopCooldown = 20 * time.Second
	routerMaxLSDBEntries    = 64
	routerMaxLinksPerLSA    = 16
	routerHopPenalty        = 12.0
	routerLossWeight        = 30.0
	routerUnmeasuredRTTMs   = 45.0
)

// LinkMetric describes one measured direct adjacency edge in LSA gossip.
type LinkMetric struct {
	PeerID  string  `json:"p"`
	RTTMs   float64 `json:"r"`
	LossPct float64 `json:"l,omitempty"`
}

// LinkStateAdv is the peer-signed/authenticated direct adjacency list flooded over msgLinkState (0x0F).
type LinkStateAdv struct {
	From  string       `json:"from"`
	Seq   uint64       `json:"seq"`
	Links []LinkMetric `json:"links"`
}

// RoutePlan is the chosen multi-hop relay path computed by MeshRouter.
type RoutePlan struct {
	NextHopID  string
	FullPath   []string
	RelayHops  int
	EstRTTMs   float64
	EstLossPct float64
	TotalCost  float64
}

type lsaRecord struct {
	adv        LinkStateAdv
	receivedAt time.Time
}

type reverseRelayHint struct {
	prevHopID string
	at        time.Time
}

// MeshRouter computes decentralized shortest-cost relay paths (1..3 hops) from Link-State Gossip,
// maintains symmetric reverse-relay hints for fast initial return traffic (and legacy/macOS peers),
// and tracks failed next-hop cooldowns to prevent routing loops and 180ms thrashing.
type MeshRouter struct {
	mu            sync.RWMutex
	lsdb          map[string]lsaRecord
	reverseHint   map[string]reverseRelayHint
	failedNextHop map[string]time.Time
	lastLSAByFrom map[string]time.Time
}

// NewMeshRouter creates an empty decentralized link-state mesh router.
func NewMeshRouter() *MeshRouter {
	return &MeshRouter{
		lsdb:          make(map[string]lsaRecord),
		reverseHint:   make(map[string]reverseRelayHint),
		failedNextHop: make(map[string]time.Time),
		lastLSAByFrom: make(map[string]time.Time),
	}
}

func failedHopKey(targetID, nextHopID string) string {
	return targetID + "\x00" + nextHopID
}

func sanitizeMetric(m LinkMetric) (LinkMetric, bool) {
	if m.PeerID == "" {
		return LinkMetric{}, false
	}
	if math.IsNaN(m.RTTMs) || math.IsInf(m.RTTMs, 0) || m.RTTMs < 0 {
		m.RTTMs = 0
	}
	if m.RTTMs > 5000 {
		m.RTTMs = 5000
	}
	if math.IsNaN(m.LossPct) || math.IsInf(m.LossPct, 0) || m.LossPct < 0 {
		m.LossPct = 0
	}
	if m.LossPct > 100 {
		m.LossPct = 100
	}
	return m, true
}

// EdgeCost computes the routing cost of a single link, penalizing packet loss heavily
// and adding hopPenalty for every intermediate relay hop.
func EdgeCost(rttMs, lossPct float64, isRelayEdge bool) float64 {
	r := rttMs
	if r <= 0 {
		r = routerUnmeasuredRTTMs
	}
	if r < 1.0 {
		r = 1.0
	}
	l := lossPct
	if l < 0 {
		l = 0
	}
	cost := r + l*routerLossWeight
	if isRelayEdge {
		cost += routerHopPenalty
	}
	return cost
}

func sameLinkPeerSet(a, b []LinkMetric) bool {
	if len(a) != len(b) {
		return false
	}
	set := make(map[string]struct{}, len(a))
	for _, x := range a {
		set[x.PeerID] = struct{}{}
	}
	for _, y := range b {
		if _, ok := set[y.PeerID]; !ok {
			return false
		}
	}
	return true
}

// IngestLSA records an incoming LSA if its sequence number is strictly newer than what is stored.
// Returns true when the LSA is new and should be flooded once to other direct neighbors.
func (r *MeshRouter) IngestLSA(lsa LinkStateAdv, now time.Time) bool {
	if lsa.From == "" || lsa.Seq == 0 {
		return false
	}
	cleanLinks := make([]LinkMetric, 0, len(lsa.Links))
	seen := make(map[string]bool, len(lsa.Links))
	for _, lm := range lsa.Links {
		if len(cleanLinks) >= routerMaxLinksPerLSA {
			break
		}
		if lm.PeerID == lsa.From || seen[lm.PeerID] {
			continue
		}
		if cm, ok := sanitizeMetric(lm); ok {
			seen[cm.PeerID] = true
			cleanLinks = append(cleanLinks, cm)
		}
	}
	lsa.Links = cleanLinks

	r.mu.Lock()
	defer r.mu.Unlock()

	if prev, ok := r.lsdb[lsa.From]; ok {
		if lsa.Seq <= prev.adv.Seq {
			return false
		}
		// Only throttle rapid metric-only updates; topology changes (added/removed neighbors) ALWAYS flood immediately.
		if sameLinkPeerSet(prev.adv.Links, lsa.Links) {
			if lastAt, ok2 := r.lastLSAByFrom[lsa.From]; ok2 && now.Sub(lastAt) < 250*time.Millisecond {
				r.lsdb[lsa.From] = lsaRecord{adv: lsa, receivedAt: now}
				return false
			}
		}
	} else if len(r.lsdb) >= routerMaxLSDBEntries {
		// Evict expired entries first, then oldest.
		for k, rec := range r.lsdb {
			if now.Sub(rec.receivedAt) > routerLSATTL {
				delete(r.lsdb, k)
			}
		}
		if len(r.lsdb) >= routerMaxLSDBEntries {
			var oldestK string
			var oldestT time.Time
			first := true
			for k, rec := range r.lsdb {
				if first || rec.receivedAt.Before(oldestT) {
					oldestK = k
					oldestT = rec.receivedAt
					first = false
				}
			}
			if oldestK != "" {
				delete(r.lsdb, oldestK)
			}
		}
	}

	r.lsdb[lsa.From] = lsaRecord{adv: lsa, receivedAt: now}
	r.lastLSAByFrom[lsa.From] = now
	return true
}

// RecordReverseHint records that an inner frame from senderID arrived via direct neighbor prevHopID.
func (r *MeshRouter) RecordReverseHint(senderID, prevHopID string, now time.Time) {
	if senderID == "" || prevHopID == "" || senderID == prevHopID {
		return
	}
	r.mu.Lock()
	r.reverseHint[senderID] = reverseRelayHint{prevHopID: prevHopID, at: now}
	r.mu.Unlock()
}

// MarkNextHopFailed temporarily blacklists (targetID -> nextHopID) for routerFailedHopCooldown.
func (r *MeshRouter) MarkNextHopFailed(targetID, nextHopID string, now time.Time) {
	if targetID == "" || nextHopID == "" {
		return
	}
	r.mu.Lock()
	r.failedNextHop[failedHopKey(targetID, nextHopID)] = now.Add(routerFailedHopCooldown)
	r.mu.Unlock()
}

// ClearNextHopFailed removes any failure cooldown on (targetID -> nextHopID).
func (r *MeshRouter) ClearNextHopFailed(targetID, nextHopID string) {
	if targetID == "" || nextHopID == "" {
		return
	}
	r.mu.Lock()
	delete(r.failedNextHop, failedHopKey(targetID, nextHopID))
	r.mu.Unlock()
}

// RemovePeer purges stored routing metadata for a removed peer.
func (r *MeshRouter) RemovePeer(peerID string) {
	r.mu.Lock()
	delete(r.lsdb, peerID)
	delete(r.reverseHint, peerID)
	delete(r.lastLSAByFrom, peerID)
	r.mu.Unlock()
}

// Reset clears LSDB, reverse hints, and failed-hop cooldowns.
func (r *MeshRouter) Reset() {
	r.mu.Lock()
	r.lsdb = make(map[string]lsaRecord)
	r.reverseHint = make(map[string]reverseRelayHint)
	r.failedNextHop = make(map[string]time.Time)
	r.lastLSAByFrom = make(map[string]time.Time)
	r.mu.Unlock()
}

// ComputeBestPath runs Dijkstra over localDirect + non-expired LSDB to find the lowest-cost
// 1..maxRelayHops relay path from selfID to targetID (excluding direct selfID->targetID edge).
// When LSDB has not converged yet (or target is a legacy/macOS peer without LSA), falls back
// to reverseHint if the hinted prevHopID is currently directly active.
func (r *MeshRouter) ComputeBestPath(selfID, targetID string, localDirect map[string]LinkMetric, maxRelayHops int, now time.Time) (RoutePlan, bool) {
	if selfID == "" || targetID == "" || selfID == targetID || len(localDirect) == 0 {
		return RoutePlan{}, false
	}
	if maxRelayHops <= 0 {
		maxRelayHops = 2
	}
	if maxRelayHops > 3 {
		maxRelayHops = 3
	}

	r.mu.RLock()
	// Snapshot adjacency graph from LSDB + localDirect.
	adj := make(map[string]map[string]LinkMetric, len(r.lsdb)+1)
	addEdge := func(u, v string, m LinkMetric) {
		if u == "" || v == "" || u == v {
			return
		}
		if adj[u] == nil {
			adj[u] = make(map[string]LinkMetric)
		}
		adj[u][v] = m
	}

	// Build LSDB edges (fresh only), treating each reported direct link symmetrically when missing reverse.
	for from, rec := range r.lsdb {
		if from == selfID || now.Sub(rec.receivedAt) > routerLSATTL {
			continue
		}
		for _, lm := range rec.adv.Links {
			if lm.PeerID == "" || lm.PeerID == from {
				continue
			}
			addEdge(from, lm.PeerID, lm)
			// Symmetric fallback for peers that haven't published LSA yet (e.g., legacy/macOS clients).
			if lm.PeerID != selfID {
				if adj[lm.PeerID] == nil {
					adj[lm.PeerID] = make(map[string]LinkMetric)
				}
				if _, exists := adj[lm.PeerID][from]; !exists {
					adj[lm.PeerID][from] = LinkMetric{PeerID: from, RTTMs: lm.RTTMs, LossPct: lm.LossPct}
				}
			}
		}
	}

	// Local direct edges from selfID (exclude direct self->target edge and cooled-down next hops).
	for nh, lm := range localDirect {
		if nh == "" || nh == selfID || nh == targetID {
			continue
		}
		if exp, failed := r.failedNextHop[failedHopKey(targetID, nh)]; failed && now.Before(exp) {
			continue
		}
		m := lm
		m.PeerID = nh
		addEdge(selfID, nh, m)
	}

	hint, hasHint := r.reverseHint[targetID]
	hintValid := hasHint && now.Sub(hint.at) <= routerReverseHintTTL
	if hintValid {
		if exp, failed := r.failedNextHop[failedHopKey(targetID, hint.prevHopID)]; failed && now.Before(exp) {
			hintValid = false
		}
	}
	r.mu.RUnlock()

	// Bounded-hop Dijkstra: state is (node, edgesUsed), where 1 relay hop == 2 edges, max edges = maxRelayHops+1.
	maxEdges := maxRelayHops + 1
	type stateKey struct {
		node  string
		edges int
	}
	type stateVal struct {
		cost    float64
		rtt     float64
		loss    float64
		path    []string
		visited bool
	}

	dist := make(map[stateKey]*stateVal, len(adj)*maxEdges)
	start := stateKey{node: selfID, edges: 0}
	dist[start] = &stateVal{cost: 0, path: []string{selfID}}

	for {
		var curKey stateKey
		var curVal *stateVal
		for k, v := range dist {
			if v.visited {
				continue
			}
			if curVal == nil || v.cost < curVal.cost || (v.cost == curVal.cost && k.edges < curKey.edges) {
				curKey = k
				curVal = v
			}
		}
		if curVal == nil {
			break
		}
		curVal.visited = true
		if curKey.edges >= maxEdges {
			continue
		}
		neighbors := adj[curKey.node]
		for nextNode, lm := range neighbors {
			// Prevent simple loops inside path.
			inPath := false
			for _, p := range curVal.path {
				if p == nextNode {
					inPath = true
					break
				}
			}
			if inPath {
				continue
			}
			nextEdges := curKey.edges + 1
			// First edge out of selfID goes to first relay hop; add hopPenalty for every intermediate relay node.
			isRelayHop := nextNode != targetID
			eCost := EdgeCost(lm.RTTMs, lm.LossPct, isRelayHop)
			eRTT := lm.RTTMs
			if eRTT <= 0 {
				eRTT = routerUnmeasuredRTTMs
			}
			// Combined loss across independent hops: 1 - (1-l1)(1-l2)
			combLoss := 100.0 * (1.0 - (1.0-curVal.loss/100.0)*(1.0-lm.LossPct/100.0))
			newCost := curVal.cost + eCost

			nk := stateKey{node: nextNode, edges: nextEdges}
			prev, ok := dist[nk]
			if !ok || newCost < prev.cost {
				np := make([]string, len(curVal.path)+1)
				copy(np, curVal.path)
				np[len(curVal.path)] = nextNode
				dist[nk] = &stateVal{
					cost: newCost,
					rtt:  curVal.rtt + eRTT,
					loss: combLoss,
					path: np,
				}
			}
		}
	}

	var best *stateVal
	for e := 2; e <= maxEdges; e++ {
		if cand, ok := dist[stateKey{node: targetID, edges: e}]; ok {
			if best == nil || cand.cost < best.cost {
				best = cand
			}
		}
	}
	if best != nil && len(best.path) >= 3 {
		return RoutePlan{
			NextHopID:  best.path[1],
			FullPath:   best.path,
			RelayHops:  len(best.path) - 2,
			EstRTTMs:   best.rtt,
			EstLossPct: best.loss,
			TotalCost:  best.cost,
		}, true
	}

	// Fast symmetric fallback via reverseHint when LSDB has not converged yet or peer lacks LSA.
	if hintValid {
		if lm, ok := localDirect[hint.prevHopID]; ok && hint.prevHopID != targetID {
			eRTT := lm.RTTMs
			if eRTT <= 0 {
				eRTT = routerUnmeasuredRTTMs
			}
			// Estimate 2-edge cost conservatively (self->hint + hint->target).
			cost := EdgeCost(eRTT, lm.LossPct, true) + EdgeCost(routerUnmeasuredRTTMs, 0, false)
			return RoutePlan{
				NextHopID:  hint.prevHopID,
				FullPath:   []string{selfID, hint.prevHopID, targetID},
				RelayHops:  1,
				EstRTTMs:   eRTT + routerUnmeasuredRTTMs,
				EstLossPct: lm.LossPct,
				TotalCost:  cost,
			}, true
		}
	}

	return RoutePlan{}, false
}

// ShouldBypassDegraded reports whether a live direct path has degraded severely enough
// relative to relayPlan to warrant switching to an optimized relay path (hysteresis check).
func ShouldBypassDegraded(direct LinkMetric, relayPlan RoutePlan) bool {
	if relayPlan.RelayHops <= 0 || relayPlan.NextHopID == "" {
		return false
	}
	directCost := EdgeCost(direct.RTTMs, direct.LossPct, false)
	if directCost > relayPlan.TotalCost*1.5 && (directCost-relayPlan.TotalCost) >= 40.0 {
		return true
	}
	if direct.LossPct >= 5.0 && relayPlan.EstLossPct < 1.0 {
		return true
	}
	return false
}

// SnapshotLSAs returns all non-expired LSAs in the local LSDB so a newly connected
// direct neighbor can immediately converge to the full mesh topology (OSPF-style DB sync).
func (r *MeshRouter) SnapshotLSAs(now time.Time) []LinkStateAdv {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]LinkStateAdv, 0, len(r.lsdb))
	for _, rec := range r.lsdb {
		if now.Sub(rec.receivedAt) > routerLSATTL {
			continue
		}
		out = append(out, rec.adv)
	}
	return out
}

// SnapshotEdges returns a deterministic deduplicated list of currently known mesh edges
// for SVG topology visualization.
func (r *MeshRouter) SnapshotEdges(selfID string, localDirect map[string]LinkMetric, activeEdges map[string]bool, now time.Time) []core.TopologyEdge {
	type edgeKey struct{ a, b string }
	canon := func(u, v string) edgeKey {
		if u < v {
			return edgeKey{u, v}
		}
		return edgeKey{v, u}
	}
	edges := make(map[edgeKey]core.TopologyEdge)

	for peerID, lm := range localDirect {
		if peerID == "" || peerID == selfID {
			continue
		}
		k := canon(selfID, peerID)
		edges[k] = core.TopologyEdge{
			From:    k.a,
			To:      k.b,
			RTTMs:   lm.RTTMs,
			LossPct: lm.LossPct,
			Direct:  true,
			Active:  activeEdges[k.a+"\x00"+k.b] || activeEdges[k.b+"\x00"+k.a],
		}
	}

	r.mu.RLock()
	for from, rec := range r.lsdb {
		if now.Sub(rec.receivedAt) > routerLSATTL {
			continue
		}
		for _, lm := range rec.adv.Links {
			if lm.PeerID == "" || lm.PeerID == from {
				continue
			}
			k := canon(from, lm.PeerID)
			if _, exists := edges[k]; exists {
				continue
			}
			edges[k] = core.TopologyEdge{
				From:    k.a,
				To:      k.b,
				RTTMs:   lm.RTTMs,
				LossPct: lm.LossPct,
				Direct:  true,
				Active:  activeEdges[k.a+"\x00"+k.b] || activeEdges[k.b+"\x00"+k.a],
			}
		}
	}
	r.mu.RUnlock()

	out := make([]core.TopologyEdge, 0, len(edges))
	for _, e := range edges {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].From != out[j].From {
			return out[i].From < out[j].From
		}
		return out[i].To < out[j].To
	})
	return out
}

// relayTokenBucket enforces a lightweight per-node relay egress rate cap (anti-PCDN / uplink protection).
type relayTokenBucket struct {
	mu           sync.Mutex
	bytesPerSec  float64
	burstBytes   float64
	tokens       float64
	lastRefillAt time.Time
}

func newRelayTokenBucket(kbps int) *relayTokenBucket {
	b := &relayTokenBucket{}
	b.SetRateKbps(kbps)
	return b
}

func (b *relayTokenBucket) SetRateKbps(kbps int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if kbps <= 0 {
		b.bytesPerSec = 0
		b.burstBytes = 0
		b.tokens = 0
		return
	}
	bps := float64(kbps) * 1000.0 / 8.0
	burst := bps * 0.25
	if burst < 65536 {
		burst = 65536
	}
	b.bytesPerSec = bps
	b.burstBytes = burst
	b.tokens = burst
	b.lastRefillAt = time.Now()
}

func (b *relayTokenBucket) Allow(nBytes int, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.bytesPerSec <= 0 {
		return true
	}
	if b.lastRefillAt.IsZero() {
		b.lastRefillAt = now
		b.tokens = b.burstBytes
	} else {
		elapsed := now.Sub(b.lastRefillAt).Seconds()
		if elapsed > 0 {
			b.tokens += elapsed * b.bytesPerSec
			if b.tokens > b.burstBytes {
				b.tokens = b.burstBytes
			}
			b.lastRefillAt = now
		}
	}
	cost := float64(nBytes)
	if b.tokens < cost {
		return false
	}
	b.tokens -= cost
	return true
}
