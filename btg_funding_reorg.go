package lnd

import (
	"errors"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/btcsuite/btcd/wire"
	"github.com/lightningnetwork/lnd/channeldb"
	"github.com/lightningnetwork/lnd/htlcswitch"
	"github.com/lightningnetwork/lnd/lnwire"
	"github.com/lightningnetwork/lnd/peer"
)

// btgFundingReorgGate is latched on the notifier goroutine before a Core
// rewind. Its callbacks perform no database, RPC, or peer work. An unresolved
// ancestor or negative floor rejects adds on every ordinary confirmed channel.
type btgFundingReorgGate struct {
	// admission serializes a notifier latch with the funding check and
	// LightningChannel add mutation. The ordinary peer admission check also
	// takes this lock before it can suspend an outpoint.
	admission sync.Mutex
	// sequence orders trace markers from admitted adds and notifier rewinds
	// within this process, independently of asynchronous log emission.
	sequence    atomic.Uint64
	mu          sync.RWMutex
	generation  uint64
	floor       int32
	active      bool
	unresolved  bool
	connected   bool
	failure     error
	recoverable bool
	wake        chan struct{}
	suspended   map[wire.OutPoint]struct{}
}

func newBTGFundingReorgGate() *btgFundingReorgGate {
	return &btgFundingReorgGate{
		wake:      make(chan struct{}, 1),
		suspended: make(map[wire.OutPoint]struct{}),
	}
}

func (g *btgFundingReorgGate) signal() {
	select {
	case g.wake <- struct{}{}:
	default:
	}
}

func (g *btgFundingReorgGate) rewind(floor int32) {
	requestSequence := g.sequence.Add(1)
	var blockedSequence uint64
	// A failed TryLock records actual contention before falling back to the
	// same blocking lock. Sequence numbers distinguish this from a goroutine
	// merely being preempted between the request marker and Lock.
	if !g.admission.TryLock() {
		blockedSequence = g.sequence.Add(1)
		g.admission.Lock()
	}
	acquiredSequence := g.sequence.Add(1)
	defer func() {
		g.admission.Unlock()
		srvrLog.Tracef("BTG funding notifier rewind request_seq=%d "+
			"blocked_seq=%d acquired_seq=%d floor=%d",
			requestSequence, blockedSequence, acquiredSequence, floor)
	}()
	g.mu.Lock()
	if !g.active {
		g.floor = floor
	} else if floor >= 0 && floor < g.floor {
		g.floor = floor
	}
	if floor < 0 {
		g.unresolved = true
		if g.floor < 0 {
			g.floor = math.MaxInt32
		}
	}
	if g.failure != nil {
		g.floor = -1
		g.unresolved = false
	}
	g.active = true
	g.connected = false
	g.generation++
	g.mu.Unlock()
	g.signal()
}

// resolveMissed distinguishes a forward notification gap from an actual
// rewind after HandleMissedBlocks finds the common ancestor. A successful
// catchup also clears an earlier direct-disconnect rewind error: Core may
// already be below the notifier's old tip during a burst of disconnects.
// Until catchup succeeds, admission remains closed.
func (g *btgFundingReorgGate) resolveMissed(floor int32, rewound bool) {
	g.admission.Lock()
	defer g.admission.Unlock()
	g.mu.Lock()
	if g.active && (g.failure == nil || g.recoverable) {
		g.failure = nil
		g.recoverable = false
		if rewound && floor < g.floor {
			g.floor = floor
		}
		g.unresolved = false
	}
	g.mu.Unlock()
	g.signal()
}

func (g *btgFundingReorgGate) blockConnected() {
	g.admission.Lock()
	defer g.admission.Unlock()
	g.mu.Lock()
	active := g.active
	if active {
		g.connected = true
	}
	g.mu.Unlock()
	if active {
		g.signal()
	}
}

func (g *btgFundingReorgGate) failed(err error) {
	g.latchFailure(err, false)
}

// rewindFailed is reserved for a direct Core disconnect whose height may
// already be below the notifier's old best. Only a later successful missed
// block catchup may clear this particular failure.
func (g *btgFundingReorgGate) rewindFailed(err error) {
	g.latchFailure(err, true)
}

func (g *btgFundingReorgGate) latchFailure(err error, recoverable bool) {
	g.admission.Lock()
	defer g.admission.Unlock()
	g.mu.Lock()
	g.active = true
	g.connected = false
	g.floor = -1
	g.unresolved = false
	if g.failure == nil || g.recoverable || !recoverable {
		g.failure = err
		g.recoverable = recoverable
	}
	g.generation++
	g.mu.Unlock()
	g.signal()
}

func (g *btgFundingReorgGate) snapshot() (uint64, int32, bool, bool,
	bool, error) {

	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.generation, g.floor, g.active, g.unresolved, g.connected,
		g.failure
}

func (g *btgFundingReorgGate) finish(generation uint64,
	moved, canonical []wire.OutPoint) bool {

	g.admission.Lock()
	defer g.admission.Unlock()
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.generation != generation || g.failure != nil || g.unresolved {
		return false
	}
	for _, point := range moved {
		g.suspended[point] = struct{}{}
	}
	for _, point := range canonical {
		delete(g.suspended, point)
	}
	g.active = false
	g.connected = false
	return true
}

// beginAdd keeps a successful funding check and the resulting channel add
// mutation on the same side of any notifier latch. The caller must release
// immediately after AddHTLC or ReceiveHTLC, including on mutation errors.
func (g *btgFundingReorgGate) beginAdd(check func() error) (func(), error) {
	g.admission.Lock()
	acquiredSequence := g.sequence.Add(1)
	if err := check(); err != nil {
		g.sequence.Add(1)
		g.admission.Unlock()
		return nil, err
	}
	return func() {
		releaseSequence := g.sequence.Add(1)
		g.admission.Unlock()
		srvrLog.Tracef("BTG funding add permit acquired_seq=%d "+
			"release_seq=%d", acquiredSequence, releaseSequence)
	}, nil
}

func (g *btgFundingReorgGate) blocked(channel *channeldb.OpenChannel) error {
	if channel == nil {
		return errors.New("nil channel in BTG reorg gate")
	}
	if channel.IsPending || channel.IsZeroConf() ||
		channel.IsOffchainDisabled() {

		return nil
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	if _, ok := g.suspended[channel.FundingOutpoint]; ok {
		return fmt.Errorf("BTG funding location for %v is suspended",
			channel.FundingOutpoint)
	}
	if !g.active || (!g.unresolved && g.floor >= 0 &&
		uint64(channel.ShortChanID().BlockHeight) <= uint64(g.floor)) {

		return nil
	}
	return fmt.Errorf("BTG funding reorg generation %d suspends SCID %v",
		g.generation, channel.ShortChanID())
}

func (g *btgFundingReorgGate) isSuspended(point wire.OutPoint) bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	_, ok := g.suspended[point]
	return ok
}

// suspendPoint records a stable mismatch noticed by an add check even if the
// notifier has not delivered its rewind yet. A later canonical reconciliation
// may release it; this volatile hold never asserts durable relocation.
func (g *btgFundingReorgGate) suspendPoint(point wire.OutPoint,
	scidHeight uint32) {

	g.mu.Lock()
	g.suspended[point] = struct{}{}
	floor := int32(scidHeight) - 1
	if !g.active {
		g.floor = floor
		g.active = true
		g.connected = true // The add check used a captured current tip.
	} else if floor < g.floor {
		g.floor = floor
	}
	g.generation++
	g.mu.Unlock()
	g.signal()
}

// watchBTGFundingReorg runs outside the notifier and peer manager goroutines.
// A failed backend or peer operation keeps the admission latch closed and is
// retried. A disconnect-only interval leaves links removed and the latch set.
func (s *server) watchBTGFundingReorg() {
	defer s.wg.Done()
	for {
		select {
		case <-s.btgFundingReorg.wake:
		case <-s.quit:
			return
		}
		for {
			wait, err := s.reconcileBTGFundingReorg()
			if err != nil {
				srvrLog.Errorf("BTG funding reorg reconciliation: %v", err)
				select {
				case <-time.After(time.Second):
				case <-s.quit:
					return
				}
				continue
			}
			if wait {
				break
			}
		}
	}
}

// reconcileBTGFundingReorg first creates an actor barrier against new link
// activation, then removes affected links. A later connected block and checks
// against one stable Core tip either release canonical links or leave a moved
// location suspended in memory. Durable Borked needs stronger relocation
// evidence. It returns whether to wait for another notifier event.
func (s *server) reconcileBTGFundingReorg() (bool, error) {
	generation, floor, active, unresolved, connected, failure :=
		s.btgFundingReorg.snapshot()
	if !active {
		return true, nil
	}
	if unresolved {
		return true, nil
	}
	channels, err := s.chanStateDB.FetchAllOpenChannels()
	if err != nil {
		return false, fmt.Errorf("fetch open channels: %w", err)
	}
	var affected []*channeldb.OpenChannel
	for _, channel := range channels {
		if channel == nil {
			return false, errors.New("nil open channel during reorg")
		}
		if channel.IsPending || channel.IsZeroConf() ||
			channel.IsOffchainDisabled() ||
			(floor >= 0 && uint64(channel.ShortChanID().BlockHeight) <=
				uint64(floor) && !s.btgFundingReorg.isSuspended(
				channel.FundingOutpoint)) {

			continue
		}
		affected = append(affected, channel)
		if channel.IdentityPub == nil {
			return false, fmt.Errorf("nil peer key for %v",
				channel.FundingOutpoint)
		}
		chanID := lnwire.NewChanIDFromOutPoint(
			channel.FundingOutpoint,
		)
		p, err := s.FindPeer(channel.IdentityPub)
		if err != nil {
			// The server removes a peer-map entry before the peer's
			// switch links are fully torn down. The admission latch is
			// already set, so remove any link left in that interval.
			s.htlcSwitch.RemoveLink(chanID)
			if _, err := s.htlcSwitch.GetLink(chanID); !errors.Is(
				err, htlcswitch.ErrChannelLinkNotFound,
			) {
				return false, fmt.Errorf("orphan old-SCID link %v remains: %v",
					chanID, err)
			}
			continue
		}
		if !p.SetBTGChannelSuspended(channel.FundingOutpoint, true) {
			return false, fmt.Errorf("peer stopped during suspension %v",
				channel.FundingOutpoint)
		}
		p.WipeChannel(&channel.FundingOutpoint)
		if _, err := s.htlcSwitch.GetLink(chanID); !errors.Is(
			err, htlcswitch.ErrChannelLinkNotFound,
		) {
			return false, fmt.Errorf("old-SCID link %v remains: %v",
				chanID, err)
		}
	}
	if failure != nil {
		// Direct rewind failures may recover through missed-block catchup;
		// other notifier failures remain closed until restart.
		return true, nil
	}
	if !connected {
		return true, nil
	}
	tip, height, err := s.cc.ChainIO.GetBestBlock()
	if err != nil {
		return false, fmt.Errorf("get stable reorg tip: %w", err)
	}
	if tip == nil || height < 0 {
		return false, errors.New("invalid reorg tip")
	}
	var canonicalChannels []*channeldb.OpenChannel
	var movedChannels []*channeldb.OpenChannel
	for _, channel := range affected {
		if uint64(channel.ShortChanID().BlockHeight) > uint64(height) {
			return true, nil // Wait for a branch reaching the SCID height.
		}
		canonical, err := canonicalFundingLocation(
			s.cc.ChainIO, channel, *tip, height,
		)
		if err != nil {
			return false, err
		}
		if canonical {
			canonicalChannels = append(canonicalChannels, channel)
			continue
		}
		canonical, err = canonicalFundingLocation(
			s.cc.ChainIO, channel, *tip, height,
		)
		if err != nil {
			return false, err
		}
		if canonical {
			return false, fmt.Errorf("funding classification changed for %v",
				channel.FundingOutpoint)
		}
		movedChannels = append(movedChannels, channel)
	}
	endTip, endHeight, err := s.cc.ChainIO.GetBestBlock()
	if err != nil || endTip == nil || *endTip != *tip || endHeight != height {
		return false, errors.New("backend tip changed during reorg reconciliation")
	}
	latestGeneration, _, _, latestUnresolved, _, latestFailure :=
		s.btgFundingReorg.snapshot()
	if latestGeneration != generation || latestUnresolved ||
		latestFailure != nil {
		return false, nil
	}
	var movedPoints, canonicalPoints []wire.OutPoint
	for _, channel := range movedChannels {
		movedPoints = append(movedPoints, channel.FundingOutpoint)
	}
	for _, channel := range canonicalChannels {
		canonicalPoints = append(canonicalPoints, channel.FundingOutpoint)
	}
	if !s.btgFundingReorg.finish(generation, movedPoints,
		canonicalPoints) {

		return false, nil // Another rewind arrived while classifying.
	}
	for _, channel := range movedChannels {
		srvrLog.Warnf("Suspended live channel %v after SCID %v moved; "+
			"durable relocation remains unverified",
			channel.FundingOutpoint, channel.ShortChanID())
	}
	// The old link was stopped even if the original SCID returned. A peer
	// reconnect reloads its canonical channels using the ordinary admission
	// checks; it never clears a different subsystem's add suspension.
	reconnected := make(map[*peer.Brontide]struct{})
	for _, channel := range canonicalChannels {
		p, err := s.FindPeer(channel.IdentityPub)
		if err != nil {
			continue
		}
		if !p.SetBTGChannelSuspended(channel.FundingOutpoint, false) {
			continue
		}
		reconnected[p] = struct{}{}
	}
	for p := range reconnected {
		p.Disconnect(errors.New("BTG funding branch reconciled"))
	}
	return true, nil
}
