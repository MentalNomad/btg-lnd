package contractcourt

import (
	"errors"
	"testing"
	"time"

	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/wire"
	"github.com/lightningnetwork/lnd/chainntnfs"
	"github.com/lightningnetwork/lnd/channeldb"
	"github.com/lightningnetwork/lnd/input"
	"github.com/lightningnetwork/lnd/sweep"
	"github.com/stretchr/testify/require"
)

type nurseryRollbackErrorStore struct {
	NurseryStorer
	err error
}

type nurseryObservedRevertStore struct {
	NurseryStorer
	reverted chan struct{}
}

func (s *nurseryObservedRevertStore) RevertKinderToPreschool(
	chanPoint, outpoint *wire.OutPoint) error {

	select {
	case s.reverted <- struct{}{}:
	default:
	}
	return s.NurseryStorer.RevertKinderToPreschool(chanPoint, outpoint)
}

func (s *nurseryRollbackErrorStore) RevertKinderToPreschool(
	_, _ *wire.OutPoint) error {

	return s.err
}

type nurseryReconfirmNotifier struct {
	chainntnfs.ChainNotifier
	next       *chainntnfs.ConfirmationEvent
	registered chan struct{}
}

func (n *nurseryReconfirmNotifier) RegisterConfirmationsNtfn(
	_ *chainhash.Hash, _ []byte, _, _ uint32,
	_ ...chainntnfs.NotifierOption) (*chainntnfs.ConfirmationEvent, error) {

	n.registered <- struct{}{}
	return n.next, nil
}

func nurseryEvent() *chainntnfs.ConfirmationEvent {
	return chainntnfs.NewConfirmationEvent(1, func() {})
}

func nurseryEventuallyClass(t *testing.T, store *NurseryStore,
	height, confHeight uint32) {

	t.Helper()
	require.Eventually(t, func() bool {
		kids, _, err := store.FetchClass(height)
		return err == nil && len(kids) == 1 &&
			kids[0].ConfHeight() == confHeight
	}, 5*time.Second, 10*time.Millisecond)
}

// TestNurseryLiveReconfirm verifies that a preschool-derived HTLC's stored
// maturity is removed on a negative confirmation and rebound at the new
// height. Both event channel orders must end with the replacement height.
func TestNurseryLiveReconfirm(t *testing.T) {
	for _, positiveFirst := range []bool{false, true} {
		name := "negative then positive"
		if positiveFirst {
			name = "positive queued before negative"
		}
		t.Run(name, func(t *testing.T) {
			db, err := channeldb.MakeTestDB(t)
			require.NoError(t, err)
			store, err := NewNurseryStore(&chainHash, db)
			require.NoError(t, err)
			kid := kidOutputs[0]
			kid.witnessType = input.HtlcAcceptedSuccessSecondLevel
			kid.isHtlc = true
			kid.blocksToMaturity = 144
			kid.SetConfHeight(0)
			require.NoError(t, store.Incubate([]kidOutput{kid}, nil))

			first, second := nurseryEvent(), nurseryEvent()
			notifier := &nurseryReconfirmNotifier{
				next:       second,
				registered: make(chan struct{}, 1),
			}
			nursery := NewUtxoNursery(&NurseryConfig{
				Store: store, Notifier: notifier,
			})
			nursery.wg.Add(1)
			go nursery.waitForPreschoolConf(&kid, first, 2100)
			defer func() { require.NoError(t, nursery.Stop()) }()

			first.Confirmed <- &chainntnfs.TxConfirmation{
				BlockHeight: 2125,
			}
			nurseryEventuallyClass(t, store, 2269, 2125)

			if positiveFirst {
				first.Confirmed <- &chainntnfs.TxConfirmation{
					BlockHeight: 2126,
				}
			}
			first.NegativeConf <- 1
			select {
			case <-notifier.registered:
			case <-time.After(5 * time.Second):
				t.Fatal("nursery did not resubscribe after disconnect")
			}
			// The replacement subscription replays the canonical
			// confirmation even if the old channel delivered it first.
			second.Confirmed <- &chainntnfs.TxConfirmation{
				BlockHeight: 2126,
			}
			nurseryEventuallyClass(t, store, 2270, 2126)
			oldClass, _, err := store.FetchClass(2269)
			require.NoError(t, err)
			require.Empty(t, oldClass)
			report, err := nursery.NurseryReport(
				kid.OriginChanPoint(),
			)
			require.NoError(t, err)
			require.Equal(t, uint32(2270),
				report.Htlcs[0].MaturityHeight)
			second.Done <- struct{}{}
		})
	}
}

// TestNurseryPositiveRebindSuspendsTagged covers a replacement confirmation
// delivered without a separate negative event. It is still a reorg of the
// recorded output and must suspend tagged publication before rollback.
func TestNurseryPositiveRebindSuspendsTagged(t *testing.T) {
	db, err := channeldb.MakeTestDB(t)
	require.NoError(t, err)
	store, err := NewNurseryStore(&chainHash, db)
	require.NoError(t, err)
	kid := kidOutputs[0]
	kid.witnessType = input.HtlcAcceptedSuccessSecondLevel
	kid.isHtlc = true
	kid.blocksToMaturity = 144
	kid.SetConfHeight(0)
	require.NoError(t, store.Incubate([]kidOutput{kid}, nil))

	event := nurseryEvent()
	nursery := NewUtxoNursery(&NurseryConfig{
		Store:               store,
		LatchTaggedOutbound: store.LatchTaggedOutbound,
		DrainTaggedOutbound: store.DrainTaggedOutbound,
	})
	nursery.wg.Add(1)
	go nursery.waitForPreschoolConf(&kid, event, 2100)
	defer func() { require.NoError(t, nursery.Stop()) }()
	event.Confirmed <- &chainntnfs.TxConfirmation{BlockHeight: 2125}
	nurseryEventuallyClass(t, store, 2269, 2125)
	require.False(t, store.taggedSuspended.Load())
	event.Confirmed <- &chainntnfs.TxConfirmation{BlockHeight: 2126}
	nurseryEventuallyClass(t, store, 2270, 2126)
	require.True(t, store.taggedSuspended.Load())
	oldClass, _, err := store.FetchClass(2269)
	require.NoError(t, err)
	require.Empty(t, oldClass)
	event.Done <- struct{}{}
}

// TestNurseryPositiveRebindDrainsActiveSend proves the watcher releases u.mu
// while waiting for a journaled tagged send before it attempts rollback.
func TestNurseryPositiveRebindDrainsActiveSend(t *testing.T) {
	_, store, kid, admission, tx := testAcceptedNurseryOffer(t)
	event := nurseryEvent()
	drainEntered := make(chan struct{})
	reverted := make(chan struct{}, 1)
	nursery := NewUtxoNursery(&NurseryConfig{
		Store: &nurseryObservedRevertStore{
			NurseryStorer: store, reverted: reverted,
		},
		LatchTaggedOutbound: store.LatchTaggedOutbound,
		DrainTaggedOutbound: func() {
			close(drainEntered)
			store.DrainTaggedOutbound()
		},
	})
	nursery.wg.Add(1)
	go nursery.waitForPreschoolConf(&kid, event, 2100)
	defer func() { require.NoError(t, nursery.Stop()) }()

	entered := make(chan error, 1)
	releaseSend := make(chan struct{})
	defer func() {
		select {
		case <-releaseSend:
		default:
			close(releaseSend)
		}
	}()
	attemptDone := make(chan error, 1)
	go func() {
		attemptDone <- store.WithMarkerLinkedPublishIntent(
			tx, []sweep.NurseryAdmission{admission},
			func(copy *wire.MsgTx) error {
				release, err := store.BeginOutbound(
					[]*wire.MsgTx{copy},
				)
				entered <- err
				if err != nil {
					return err
				}
				<-releaseSend
				release()
				return nil
			},
		)
	}()
	select {
	case err := <-entered:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("tagged send did not start")
	}
	event.Confirmed <- &chainntnfs.TxConfirmation{BlockHeight: 2126}
	require.Eventually(t, store.taggedSuspended.Load,
		5*time.Second, time.Millisecond)
	select {
	case <-drainEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("rebind did not enter tagged drain")
	}
	require.True(t, nursery.mu.TryLock(), "rebind held u.mu during drain")
	faultBeforeRelease := nursery.fault
	nursery.mu.Unlock()
	require.NoError(t, faultBeforeRelease)
	select {
	case <-reverted:
		t.Fatal("rebind reached rollback before tagged send release")
	default:
	}
	oldClass, _, err := store.FetchClass(2269)
	require.NoError(t, err)
	require.Len(t, oldClass, 1)
	select {
	case err := <-attemptDone:
		t.Fatalf("tagged send finished before release: %v", err)
	default:
	}
	close(releaseSend)
	select {
	case err := <-attemptDone:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("tagged send did not drain")
	}
	select {
	case <-reverted:
	case <-time.After(5 * time.Second):
		t.Fatal("rebind did not attempt rollback after drain")
	}
	require.Eventually(t, func() bool {
		nursery.mu.Lock()
		defer nursery.mu.Unlock()
		return errors.Is(nursery.fault, ErrSweepOfferUnresolved)
	}, 5*time.Second, time.Millisecond)
}

// TestNurseryReorgRollbackFailureStopsNewHandoffs checks that an observed
// store failure on disconnect latches a nursery fault before the old class
// can offer another sweep.
func TestNurseryReorgRollbackFailureStopsNewHandoffs(t *testing.T) {
	db, err := channeldb.MakeTestDB(t)
	require.NoError(t, err)
	store, err := NewNurseryStore(&chainHash, db)
	require.NoError(t, err)
	kid := kidOutputs[0]
	kid.witnessType = input.HtlcAcceptedSuccessSecondLevel
	kid.isHtlc = true
	kid.blocksToMaturity = 144
	kid.SetConfHeight(0)
	require.NoError(t, store.Incubate([]kidOutput{kid}, nil))

	failure := errors.New("injected rollback failure")
	first := nurseryEvent()
	nursery := NewUtxoNursery(&NurseryConfig{
		Store: &nurseryRollbackErrorStore{
			NurseryStorer: store, err: failure,
		},
		LatchTaggedOutbound: store.LatchTaggedOutbound,
		DrainTaggedOutbound: store.DrainTaggedOutbound,
	})
	nursery.wg.Add(1)
	go nursery.waitForPreschoolConf(&kid, first, 2100)
	defer func() { require.NoError(t, nursery.Stop()) }()
	first.Confirmed <- &chainntnfs.TxConfirmation{BlockHeight: 2125}
	nurseryEventuallyClass(t, store, 2269, 2125)
	nursery.mu.Lock()
	locked := true
	defer func() {
		if locked {
			nursery.mu.Unlock()
		}
	}()
	negativeSent := make(chan struct{})
	go func() {
		first.NegativeConf <- 1
		close(negativeSent)
	}()
	// Suspension is the first event action, before the watcher can take
	// u.mu to roll the kindergarten output back.
	require.Eventually(t, store.taggedSuspended.Load,
		5*time.Second, time.Millisecond)
	nursery.mu.Unlock()
	locked = false
	select {
	case <-negativeSent:
	case <-time.After(5 * time.Second):
		t.Fatal("negative confirmation was not delivered")
	}
	require.Eventually(t, func() bool {
		nursery.mu.Lock()
		defer nursery.mu.Unlock()
		return errors.Is(nursery.fault, failure)
	}, 5*time.Second, 10*time.Millisecond)
	require.True(t, store.taggedSuspended.Load())
	require.ErrorIs(t, nursery.graduateClass(2269), failure)
	oldClass, _, err := store.FetchClass(2269)
	require.NoError(t, err)
	require.Len(t, oldClass, 1)
}
