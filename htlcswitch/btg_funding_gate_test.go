package htlcswitch

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcutil"
	"github.com/lightningnetwork/lnd/lntypes"
	"github.com/lightningnetwork/lnd/lnwire"
	"github.com/stretchr/testify/require"
)

type btgRecordingMailbox struct {
	MailBox
	failed int
	acked  int
}

func (m *btgRecordingMailbox) FailAdd(*htlcPacket) {
	m.failed++
}

func (m *btgRecordingMailbox) AckPacket(CircuitKey) bool {
	m.acked++
	return true
}

type btgPostLatchPeer struct {
	*mockPeer
	latched     *bool
	addAfter    bool
	commitAfter bool
}

func (p *btgPostLatchPeer) SendMessage(sync bool,
	msgs ...lnwire.Message) error {

	for _, msg := range msgs {
		switch msg.(type) {
		case *lnwire.UpdateAddHTLC:
			p.addAfter = *p.latched
		case *lnwire.CommitSig:
			p.commitAfter = *p.latched
		}
	}
	return p.mockPeer.SendMessage(sync, msgs...)
}

type btgPostLatchCircuits struct {
	CircuitModifier
	latched     *bool
	openedAfter bool
}

// btgPausedPostLatchPeer holds the first wire add after the channel mutation
// has released its funding permit. A second switch packet can then be queued
// while the link actor is still finishing the first packet's handoff.
type btgPausedPostLatchPeer struct {
	*mockPeer
	firstAdd chan struct{}
	resume   chan struct{}
	once     sync.Once
}

func (p *btgPausedPostLatchPeer) SendMessage(sync bool,
	msgs ...lnwire.Message) error {

	for _, msg := range msgs {
		if _, ok := msg.(*lnwire.UpdateAddHTLC); ok {
			p.once.Do(func() {
				close(p.firstAdd)
				<-p.resume
			})
		}
	}

	return p.mockPeer.SendMessage(sync, msgs...)
}

func (c *btgPostLatchCircuits) OpenCircuits(keys ...Keystone) error {
	c.openedAfter = *c.latched
	return c.CircuitModifier.OpenCircuits(keys...)
}

// TestBTGFundingGateRejectsOutgoingAdd verifies the switch packet is failed
// before it enters the channel's local commitment state.
func TestBTGFundingGateRejectsOutgoingAdd(t *testing.T) {
	const chanAmt = btcutil.SatoshiPerBitcoin * 5
	harness, err := newSingleLinkTestHarness(t, chanAmt, 0)
	require.NoError(t, err)
	link, ok := harness.aliceLink.(*channelLink)
	require.True(t, ok)

	checks := 0
	link.cfg.CheckBTGFunding = func() error {
		checks++
		return errors.New("synthetic noncanonical funding")
	}
	failures := make(chan LinkFailureError, 1)
	link.cfg.OnChannelFailure = func(_ lnwire.ChannelID,
		_ lnwire.ShortChannelID, failure LinkFailureError) {

		failures <- failure
	}
	mailbox := &btgRecordingMailbox{}
	link.mailBox = mailbox
	add, _ := generateHtlcAndInvoice(t, 0)
	pkt := &htlcPacket{htlc: add, amount: add.Amount}
	before := link.channel.NumPendingUpdates(
		lntypes.Local, lntypes.Remote,
	)
	err = link.handleDownstreamUpdateAdd(context.Background(), pkt)
	require.Error(t, err)
	require.Equal(t, 1, checks)
	require.Equal(t, 1, mailbox.failed)
	require.Equal(t, before, link.channel.NumPendingUpdates(
		lntypes.Local, lntypes.Remote,
	))
	require.True(t, link.IsFlushing(Outgoing))
	require.True(t, link.IsFlushing(Incoming))
	require.True(t, link.failed)
	select {
	case failure := <-failures:
		require.Equal(t, ErrBTGFundingLocation, failure.code)
		require.Equal(t, LinkFailureDisconnect, failure.FailureAction)
		require.False(t, failure.PermanentFailure)
		require.False(t, failure.ShouldSendToPeer())
	default:
		t.Fatal("funding gate did not report link failure")
	}
}

// TestBTGFundingGateRejectsRemoteAdd covers the peer-originated add path that
// a two-honest-peer live reorg test cannot reach: the sender's own outgoing
// gate should reject the packet before this path is exercised on the receiver.
func TestBTGFundingGateRejectsRemoteAdd(t *testing.T) {
	const chanAmt = btcutil.SatoshiPerBitcoin * 5
	harness, err := newSingleLinkTestHarness(t, chanAmt, 0)
	require.NoError(t, err)

	link, ok := harness.aliceLink.(*channelLink)
	require.True(t, ok)
	sentinel := errors.New("synthetic noncanonical funding")
	checks := 0
	link.cfg.CheckBTGFunding = func() error {
		checks++
		return sentinel
	}
	failures := make(chan LinkFailureError, 1)
	link.cfg.OnChannelFailure = func(_ lnwire.ChannelID,
		_ lnwire.ShortChannelID, failure LinkFailureError) {

		failures <- failure
	}

	before := link.channel.NumPendingUpdates(
		lntypes.Remote, lntypes.Local,
	)
	add, _ := generateHtlcAndInvoice(t, 0)
	err = link.processRemoteUpdateAddHTLC(add)
	require.ErrorIs(t, err, sentinel)
	require.Equal(t, 1, checks)
	require.Equal(t, before, link.channel.NumPendingUpdates(
		lntypes.Remote, lntypes.Local,
	))
	require.True(t, link.IsFlushing(Outgoing))
	require.True(t, link.IsFlushing(Incoming))
	require.True(t, link.failed)
	select {
	case failure := <-failures:
		require.Equal(t, ErrBTGFundingLocation, failure.code)
		require.Equal(t, LinkFailureDisconnect, failure.FailureAction)
		require.False(t, failure.PermanentFailure)
		require.False(t, failure.ShouldSendToPeer())
	default:
		t.Fatal("funding gate did not report link failure")
	}
}

func TestBTGFundingPermitSpansRemoteAddMutation(t *testing.T) {
	const chanAmt = btcutil.SatoshiPerBitcoin * 5
	harness, err := newSingleLinkTestHarness(t, chanAmt, 0)
	require.NoError(t, err)
	link, ok := harness.aliceLink.(*channelLink)
	require.True(t, ok)

	before := link.channel.NumPendingUpdates(
		lntypes.Remote, lntypes.Local,
	)
	checks, releases := 0, 0
	link.cfg.BeginBTGFundingAdd = func() (func(), error) {
		checks++
		require.Equal(t, before, link.channel.NumPendingUpdates(
			lntypes.Remote, lntypes.Local,
		))
		return func() {
			releases++
			require.Equal(t, before+1, link.channel.NumPendingUpdates(
				lntypes.Remote, lntypes.Local,
			))
		}, nil
	}

	add, _ := generateHtlcAndInvoice(t, 0)
	require.NoError(t, link.processRemoteUpdateAddHTLC(add))
	require.Equal(t, 1, checks)
	require.Equal(t, 1, releases)
}

// A test-local lock holder waiting on an outgoing add permit must observe
// its completed channel-state append after release. The root gate has a
// separate test for notifier latch serialization.
func TestBTGFundingPermitOrdersOutgoingAppend(t *testing.T) {
	const chanAmt = btcutil.SatoshiPerBitcoin * 5
	harness, err := newSingleLinkTestHarness(t, chanAmt, 0)
	require.NoError(t, err)
	link, ok := harness.aliceLink.(*channelLink)
	require.True(t, ok)

	var admission sync.Mutex
	entered := make(chan struct{})
	proceed := make(chan struct{})
	var proceedOnce sync.Once
	unblock := func() {
		proceedOnce.Do(func() { close(proceed) })
	}
	link.cfg.BeginBTGFundingAdd = func() (func(), error) {
		admission.Lock()
		close(entered)
		<-proceed
		return admission.Unlock, nil
	}
	before := link.channel.NumPendingUpdates(
		lntypes.Local, lntypes.Remote,
	)
	add, _ := generateHtlcAndInvoice(t, 0)
	pkt := &htlcPacket{htlc: add, amount: add.Amount}
	addDone := make(chan error, 1)
	go func() {
		addDone <- link.handleDownstreamUpdateAdd(
			context.Background(), pkt,
		)
	}()
	notifierSaw := make(chan uint64, 1)
	notifierDone := make(chan struct{})
	addJoined, notifierLaunched := false, false
	defer func() {
		unblock()
		if !addJoined {
			select {
			case <-addDone:
			case <-time.After(5 * time.Second):
				t.Error("outgoing add goroutine remained active")
			}
		}
		if notifierLaunched {
			select {
			case <-notifierDone:
			case <-time.After(5 * time.Second):
				t.Error("notifier analog goroutine remained active")
			}
		}
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("outgoing add never reached funding permit")
	}

	attempted := make(chan struct{})
	notifierLaunched = true
	go func() {
		defer close(notifierDone)
		close(attempted)
		admission.Lock()
		pending := link.channel.NumPendingUpdates(
			lntypes.Local, lntypes.Remote,
		)
		admission.Unlock()
		notifierSaw <- pending
	}()
	<-attempted
	select {
	case <-notifierSaw:
		t.Fatal("notifier entered while add permit was held")
	case <-time.After(50 * time.Millisecond):
	}
	unblock()
	select {
	case err := <-addDone:
		addJoined = true
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("outgoing add did not finish")
	}
	select {
	case pending := <-notifierSaw:
		require.Equal(t, before+1, pending)
	case <-time.After(5 * time.Second):
		t.Fatal("notifier did not enter after outgoing add")
	}
}

func TestBTGFundingPermitReleasedOnRemoteMutationError(t *testing.T) {
	const chanAmt = btcutil.SatoshiPerBitcoin * 5
	harness, err := newSingleLinkTestHarness(t, chanAmt, 0)
	require.NoError(t, err)
	link, ok := harness.aliceLink.(*channelLink)
	require.True(t, ok)

	checks, releases := 0, 0
	link.cfg.BeginBTGFundingAdd = func() (func(), error) {
		checks++
		return func() { releases++ }, nil
	}
	before := link.channel.NumPendingUpdates(
		lntypes.Remote, lntypes.Local,
	)
	add, _ := generateHtlcAndInvoice(t, 1)
	require.Error(t, link.processRemoteUpdateAddHTLC(add))
	require.Equal(t, 1, checks)
	require.Equal(t, 1, releases)
	require.Equal(t, before, link.channel.NumPendingUpdates(
		lntypes.Remote, lntypes.Local,
	))
}

// TestBTGFundingPermitPostReleaseHandoff records the current boundary after
// an admitted local AddHTLC. A notifier latch at permit release precedes the
// circuit, wire add and batch-one commitment work. This is a diagnostic of
// ordering, not a proof that the resulting channel outcome is unsafe.
func TestBTGFundingPermitPostReleaseHandoff(t *testing.T) {
	const chanAmt = btcutil.SatoshiPerBitcoin * 5
	harness, err := newSingleLinkTestHarness(t, chanAmt, 0)
	require.NoError(t, err)
	link, ok := harness.aliceLink.(*channelLink)
	require.True(t, ok)
	link.cfg.BatchSize = 1
	mailbox := &btgRecordingMailbox{}
	link.mailBox = mailbox

	latched := false
	peer, ok := link.cfg.Peer.(*mockPeer)
	require.True(t, ok)
	peerRecorder := &btgPostLatchPeer{mockPeer: peer, latched: &latched}
	link.cfg.Peer = peerRecorder
	circuitRecorder := &btgPostLatchCircuits{
		CircuitModifier: link.cfg.Circuits,
		latched:         &latched,
	}
	link.cfg.Circuits = circuitRecorder
	link.cfg.BeginBTGFundingAdd = func() (func(), error) {
		return func() { latched = true }, nil
	}
	add, _ := generateHtlcAndInvoice(t, 0)
	pkt := &htlcPacket{htlc: add, amount: add.Amount}
	circuit := &PaymentCircuit{
		Incoming:    pkt.inKey(),
		PaymentHash: add.PaymentHash,
	}
	_, err = harness.aliceSwitch.circuits.CommitCircuits(circuit)
	require.NoError(t, err)

	require.NoError(t, link.handleDownstreamUpdateAdd(
		context.Background(), pkt,
	))
	require.True(t, latched)
	require.False(t, link.failed)
	require.Equal(t, 1, mailbox.acked)
	require.True(t, peerRecorder.addAfter)
	require.True(t, peerRecorder.commitAfter)
	require.True(t, circuitRecorder.openedAfter)
	require.NotNil(t, harness.aliceSwitch.circuits.LookupOpenCircuit(
		pkt.outKey(),
	))
	select {
	case msg := <-peer.sentMsgs:
		sent, ok := msg.(*lnwire.UpdateAddHTLC)
		require.True(t, ok)
		require.Equal(t, add.PaymentHash, sent.PaymentHash)
		require.Equal(t, pkt.outgoingHTLCID, sent.ID)
		require.Equal(t, link.ChanID(), sent.ChanID)
	default:
		t.Fatal("admitted add was not enqueued after the latch")
	}
	select {
	case msg := <-peer.sentMsgs:
		commit, ok := msg.(*lnwire.CommitSig)
		require.True(t, ok)
		require.Equal(t, link.ChanID(), commit.ChanID)
	default:
		t.Fatal("batch-one commitment was not enqueued after the latch")
	}
}

// TestBTGFundingPermitPostReleaseQueuedAdd starts the link actor and pauses
// its first wire add after the funding permit has been released. A second add
// is queued behind it after the synthetic notifier latch. The first add may
// finish its handoff, but the second must not mutate the channel or survive
// the link's joined shutdown.
func TestBTGFundingPermitPostReleaseQueuedAdd(t *testing.T) {
	const chanAmt = btcutil.SatoshiPerBitcoin * 5
	harness, err := newSingleLinkTestHarness(t, chanAmt, 0)
	require.NoError(t, err)
	link, ok := harness.aliceLink.(*channelLink)
	require.True(t, ok)
	link.cfg.BatchSize = 1

	peer, ok := link.cfg.Peer.(*mockPeer)
	require.True(t, ok)
	pausedPeer := &btgPausedPostLatchPeer{
		mockPeer: peer,
		firstAdd: make(chan struct{}),
		resume:   make(chan struct{}),
	}
	link.cfg.Peer = pausedPeer
	var resumeOnce sync.Once
	resume := func() { resumeOnce.Do(func() { close(pausedPeer.resume) }) }
	defer resume()

	latched := make(chan struct{})
	checks := make(chan bool, 2)
	link.cfg.BeginBTGFundingAdd = func() (func(), error) {
		select {
		case <-latched:
			checks <- false
			return nil, errors.New("synthetic funding reorg latch")
		default:
			checks <- true
			return func() { close(latched) }, nil
		}
	}
	failures := make(chan LinkFailureError, 1)
	link.cfg.OnChannelFailure = func(_ lnwire.ChannelID,
		_ lnwire.ShortChannelID, failure LinkFailureError) {

		failures <- failure
	}
	require.NoError(t, harness.aliceSwitch.Start())
	t.Cleanup(func() {
		require.NoError(t, harness.aliceSwitch.Stop())
	})
	require.NoError(t, harness.start())

	addOne, _ := generateHtlcAndInvoice(t, 0)
	pktOne := &htlcPacket{
		htlc: addOne, amount: addOne.Amount, incomingHTLCID: 1,
	}
	circuitOne := makePaymentCircuit(&addOne.PaymentHash, pktOne)
	pktOne.circuit = &circuitOne
	_, err = harness.aliceSwitch.circuits.CommitCircuits(&circuitOne)
	require.NoError(t, err)
	require.NoError(t, link.handleSwitchPacket(pktOne))

	select {
	case <-pausedPeer.firstAdd:
	case <-time.After(5 * time.Second):
		t.Fatal("first add did not reach post-permit wire handoff")
	}
	select {
	case <-latched:
	default:
		t.Fatal("first add reached peer before notifier latch")
	}

	addTwo, _ := generateHtlcAndInvoice(t, 1)
	pktTwo := &htlcPacket{
		htlc: addTwo, amount: addTwo.Amount, incomingHTLCID: 2,
	}
	circuitTwo := makePaymentCircuit(&addTwo.PaymentHash, pktTwo)
	pktTwo.circuit = &circuitTwo
	_, err = harness.aliceSwitch.circuits.CommitCircuits(&circuitTwo)
	require.NoError(t, err)
	require.NoError(t, link.handleSwitchPacket(pktTwo))
	resume()

	for _, want := range []lnwire.Message{addOne, &lnwire.CommitSig{}} {
		select {
		case msg := <-peer.sentMsgs:
			switch want.(type) {
			case *lnwire.UpdateAddHTLC:
				sent, ok := msg.(*lnwire.UpdateAddHTLC)
				require.True(t, ok)
				require.Equal(t, addOne.PaymentHash, sent.PaymentHash)
			case *lnwire.CommitSig:
				_, ok := msg.(*lnwire.CommitSig)
				require.True(t, ok)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("first add did not finish its wire and commitment handoff")
		}
	}
	select {
	case failure := <-failures:
		require.Equal(t, ErrBTGFundingLocation, failure.code)
	case <-time.After(5 * time.Second):
		t.Fatal("queued second add was not rejected")
	}
	require.True(t, <-checks)
	require.False(t, <-checks)

	stopped := make(chan struct{})
	go func() {
		harness.aliceSwitch.RemoveLink(link.ChanID())
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("link teardown did not join")
	}
	link.WaitForShutdown()
	require.True(t, link.failed)
	require.False(t, link.mailBox.AckPacket(pktOne.inKey()))
	require.False(t, link.mailBox.AckPacket(pktTwo.inKey()))
	require.NotNil(t, harness.aliceSwitch.circuits.LookupOpenCircuit(
		pktOne.outKey(),
	))
	require.Nil(t, harness.aliceSwitch.circuits.LookupOpenCircuit(
		pktTwo.outKey(),
	))
	require.Eventually(t, func() bool {
		return harness.aliceSwitch.circuits.LookupCircuit(
			pktTwo.inKey(),
		) == nil
	}, 5*time.Second, 10*time.Millisecond,
		"rejected add left a pending circuit")
	require.NotNil(t, harness.aliceSwitch.circuits.LookupCircuit(
		pktOne.inKey(),
	))
	select {
	case msg := <-peer.sentMsgs:
		t.Fatalf("unexpected wire message after rejected add: %T", msg)
	default:
	}
	restored, err := harness.aliceRestore()
	require.NoError(t, err)
	nextIndex, err := restored.NextLocalHtlcIndex()
	require.NoError(t, err)
	require.Equal(t, uint64(1), nextIndex)
}
