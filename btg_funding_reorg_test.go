package lnd

import (
	"errors"
	"testing"
	"time"

	"github.com/btcsuite/btcd/wire"
	"github.com/lightningnetwork/lnd/channeldb"
	"github.com/lightningnetwork/lnd/lnwire"
)

func TestBTGFundingReorgAdmissionWaitsForAddMutation(t *testing.T) {
	g := newBTGFundingReorgGate()
	channel := &channeldb.OpenChannel{
		ShortChannelID: lnwire.ShortChannelID{BlockHeight: 100},
	}
	release, err := g.beginAdd(func() error {
		return g.blocked(channel)
	})
	if err != nil {
		t.Fatalf("canonical add could not start: %v", err)
	}
	released := false
	releasePermit := func() {
		if !released {
			release()
			released = true
		}
	}
	defer releasePermit()
	if got := g.sequence.Load(); got != 1 {
		t.Fatalf("add acquisition sequence = %d, want 1", got)
	}

	started := make(chan struct{})
	rewound := make(chan struct{})
	go func() {
		close(started)
		g.rewind(99)
		close(rewound)
	}()
	defer func() {
		releasePermit()
		select {
		case <-rewound:
		case <-time.After(5 * time.Second):
			t.Error("rewind goroutine remained blocked after test exit")
		}
	}()
	<-started
	deadline := time.Now().Add(time.Second)
	for g.sequence.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := g.sequence.Load(); got != 3 {
		t.Fatalf("rewind did not record actual add-permit contention: %d", got)
	}
	select {
	case <-rewound:
		releasePermit()
		t.Fatal("rewind latched during an admitted add mutation")
	case <-time.After(100 * time.Millisecond):
	}

	// The caller's channel mutation ends here. The notifier can now latch
	// the disconnect and every later add must see that latch.
	releasePermit()
	select {
	case <-rewound:
	case <-time.After(time.Second):
		t.Fatal("rewind did not proceed after add mutation ended")
	}
	if got := g.sequence.Load(); got != 5 {
		t.Fatalf("rewind acquisition sequence = %d, want 5", got)
	}
	if err := g.blocked(channel); err == nil {
		t.Fatal("new add remained eligible after notifier rewind")
	}
}

func TestBTGFundingReorgGateKeepsOlderChannelsOpen(t *testing.T) {
	g := newBTGFundingReorgGate()
	older := &channeldb.OpenChannel{
		ShortChannelID: lnwire.ShortChannelID{BlockHeight: 100},
	}
	newer := &channeldb.OpenChannel{
		ShortChannelID: lnwire.ShortChannelID{BlockHeight: 120},
	}
	g.rewind(110)
	if err := g.blocked(older); err != nil {
		t.Fatalf("older SCID was suspended: %v", err)
	}
	if err := g.blocked(newer); err == nil {
		t.Fatal("disconnected SCID remained eligible")
	}
	oldGeneration, _, _, _, _, _ := g.snapshot()
	g.rewind(-1) // Missed-block recovery has an unknown ancestor.
	if err := g.blocked(older); err == nil {
		t.Fatal("unknown rewind floor left an ordinary SCID eligible")
	}
	g.rewind(115) // The unresolved gap must stay closed to adds.
	if err := g.blocked(older); err == nil {
		t.Fatal("unresolved gap was narrowed before reconciliation")
	}
	if g.finish(oldGeneration, nil, nil) {
		t.Fatal("stale reconciliation cleared a newer rewind")
	}
	g.resolveMissed(95, true)
	g.blockConnected()
	if _, _, _, _, connected, _ := g.snapshot(); !connected {
		t.Fatal("replacement connection did not allow reconciliation")
	}
	currentGeneration, _, _, _, _, _ := g.snapshot()
	if !g.finish(currentGeneration, nil, nil) {
		t.Fatal("stable current generation could not clear")
	}
	if err := g.blocked(newer); err != nil {
		t.Fatalf("reconciled channel remained suspended: %v", err)
	}
}

func TestBTGFundingReorgFailureNeedsCatchup(t *testing.T) {
	g := newBTGFundingReorgGate()
	channel := &channeldb.OpenChannel{
		ShortChannelID: lnwire.ShortChannelID{BlockHeight: 100},
	}
	g.rewind(99)
	g.rewindFailed(errors.New("notifier rewind failed"))
	g.blockConnected()
	generation, _, _, _, _, _ := g.snapshot()
	if g.finish(generation, nil, nil) {
		t.Fatal("notifier failure cleared without restart")
	}
	if err := g.blocked(channel); err == nil {
		t.Fatal("notifier failure left a confirmed channel eligible")
	}
	channel.IsPending = true
	if err := g.blocked(channel); err != nil {
		t.Fatalf("pending channel was incorrectly suspended: %v", err)
	}
	channel.IsPending = false
	g.resolveMissed(99, true)
	g.blockConnected()
	generation, _, _, _, _, failure := g.snapshot()
	if failure != nil || !g.finish(generation, nil, nil) {
		t.Fatal("successful missed-block catchup did not release uncertainty")
	}
	if err := g.blocked(channel); err != nil {
		t.Fatalf("reconciled channel remained blocked: %v", err)
	}
}

func TestBTGGenericNotifierFailureCannotBeClearedByCatchup(t *testing.T) {
	g := newBTGFundingReorgGate()
	channel := &channeldb.OpenChannel{
		ShortChannelID: lnwire.ShortChannelID{BlockHeight: 120},
	}
	g.rewind(119)
	g.failed(errors.New("connected height notification failed"))
	g.resolveMissed(119, true)
	g.blockConnected()
	generation, _, _, _, _, failure := g.snapshot()
	if failure == nil || g.finish(generation, nil, nil) {
		t.Fatal("generic notifier failure was cleared by unrelated catchup")
	}
	if err := g.blocked(channel); err == nil {
		t.Fatal("generic notifier failure reopened admission")
	}
	g.rewindFailed(errors.New("later direct rewind also failed"))
	g.resolveMissed(119, true)
	generation, _, _, _, _, failure = g.snapshot()
	if failure == nil || g.finish(generation, nil, nil) {
		t.Fatal("later recoverable failure overrode prior generic failure")
	}
}

func TestBTGForwardGapDoesNotBecomeReorgTeardown(t *testing.T) {
	g := newBTGFundingReorgGate()
	channel := &channeldb.OpenChannel{
		ShortChannelID: lnwire.ShortChannelID{BlockHeight: 100},
	}
	g.rewind(-1)
	if err := g.blocked(channel); err == nil {
		t.Fatal("unresolved gap admitted a channel")
	}
	_, _, _, unresolved, _, _ := g.snapshot()
	if !unresolved {
		t.Fatal("unknown ancestor did not defer link teardown")
	}
	g.resolveMissed(100, false)
	_, floor, _, unresolved, _, _ := g.snapshot()
	if unresolved || floor < int32(channel.ShortChanID().BlockHeight) {
		t.Fatal("forward-only gap retained a spurious rewind floor")
	}
	g.blockConnected()
	if err := g.blocked(channel); err != nil {
		t.Fatalf("forward-only gap suspended an unaffected channel: %v", err)
	}
}

func TestBTGSuspendedLocationSurvivesGlobalLatchClear(t *testing.T) {
	g := newBTGFundingReorgGate()
	channel := &channeldb.OpenChannel{
		ShortChannelID: lnwire.ShortChannelID{BlockHeight: 120},
	}
	g.rewind(119)
	g.blockConnected()
	generation, _, _, _, _, _ := g.snapshot()
	if !g.finish(generation, []wire.OutPoint{channel.FundingOutpoint}, nil) {
		t.Fatal("could not finish stable mismatch classification")
	}
	if err := g.blocked(channel); err == nil {
		t.Fatal("moved channel became eligible after global latch cleared")
	}
	g.rewind(119)
	g.blockConnected()
	generation, _, _, _, _, _ = g.snapshot()
	if !g.finish(generation, nil,
		[]wire.OutPoint{channel.FundingOutpoint}) {

		t.Fatal("could not finish canonical restoration")
	}
	if err := g.blocked(channel); err != nil {
		t.Fatalf("restored channel remained suspended: %v", err)
	}
}
