package contractcourt

import (
	"errors"
	"testing"
	"time"

	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/wire"
	"github.com/lightningnetwork/lnd/kvdb"
	"github.com/lightningnetwork/lnd/sweep"
	"github.com/stretchr/testify/require"
)

func outboundTestTx(outpoint wire.OutPoint) *wire.MsgTx {
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: outpoint})
	tx.AddTxOut(&wire.TxOut{Value: 1000, PkScript: []byte{0x51}})
	return tx
}

func TestNurseryOutboundRejectsMarkedPackageMember(t *testing.T) {
	_, store, kid, _, marked := testAcceptedNurseryOffer(t)
	unmarked := outboundTestTx(wire.OutPoint{
		Hash: chainhash.Hash{99}, Index: 1,
	})
	release, err := store.BeginOutbound([]*wire.MsgTx{unmarked})
	require.NoError(t, err)
	require.NotNil(t, release)
	release()

	_, err = store.BeginOutbound([]*wire.MsgTx{marked})
	require.ErrorIs(t, err, ErrSweepOfferUnresolved)
	_, err = store.BeginOutbound([]*wire.MsgTx{unmarked, marked})
	require.ErrorIs(t, err, ErrSweepOfferUnresolved)
	_, err = store.BeginOutbound([]*wire.MsgTx{outboundTestTx(
		kid.OutPoint(),
	), unmarked})
	require.ErrorIs(t, err, ErrSweepOfferUnresolved)
}

func TestNurseryOutboundSerializesMarkerCreation(t *testing.T) {
	for _, markerOnly := range []bool{false, true} {
		name := "current offer"
		if markerOnly {
			name = "marker only"
		}
		t.Run(name, func(t *testing.T) {
			_, store, kid := testKindergartenSweepOffer(t)
			tx := outboundTestTx(kid.OutPoint())
			release, err := store.BeginOutbound([]*wire.MsgTx{tx})
			require.NoError(t, err)
			defer func() {
				if release != nil {
					release()
				}
			}()

			done := make(chan error, 1)
			go func() {
				if markerOnly {
					done <- store.RecordSweepOffer(
						&kid, chainhash.Hash{5},
					)
					return
				}
				_, err := store.CreateSweepOffer(
					&kid, chainhash.Hash{5},
				)
				done <- err
			}()

			// The writer first takes offerMu and then waits for our outbound
			// read lock. Observe that state before releasing the send.
			deadline := time.After(5 * time.Second)
			for {
				if !store.offerMu.TryLock() {
					break
				}
				store.offerMu.Unlock()
				select {
				case <-deadline:
					t.Fatal("marker writer did not enter")
				case <-time.After(time.Millisecond):
				}
			}
			select {
			case err := <-done:
				t.Fatalf("marker committed during send: %v", err)
			default:
			}
			marker, err := store.FetchSweepOffer(kid.OutPoint())
			require.NoError(t, err)
			require.Nil(t, marker)

			release()
			release = nil
			select {
			case err := <-done:
				require.NoError(t, err)
			case <-time.After(5 * time.Second):
				t.Fatal("marker writer did not finish")
			}
			_, err = store.BeginOutbound([]*wire.MsgTx{tx})
			require.ErrorIs(t, err, ErrSweepOfferUnresolved)
		})
	}
}

func TestNurseryOutboundRejectsMalformedIndex(t *testing.T) {
	t.Run("value in place of bucket", func(t *testing.T) {
		db, store, kid := testKindergartenSweepOffer(t)
		require.NoError(t, kvdb.Update(db, func(tx kvdb.RwTx) error {
			chainBucket := tx.ReadWriteBucket(store.pfxChainKey)
			return chainBucket.Put(sweepOfferIndexKey, []byte{1})
		}, func() {}))
		_, err := store.BeginOutbound([]*wire.MsgTx{
			outboundTestTx(kid.OutPoint()),
		})
		require.ErrorIs(t, err, ErrSweepOfferUnresolved)
	})

	for _, nested := range []bool{false, true} {
		name := "empty marker"
		if nested {
			name = "nested marker key"
		}
		t.Run(name, func(t *testing.T) {
			db, store, kid, _, _ := testAcceptedNurseryOffer(t)
			key, err := sweepOfferOutpointKey(kid.OutPoint())
			require.NoError(t, err)
			require.NoError(t, kvdb.Update(db,
				func(tx kvdb.RwTx) error {
					chainBucket := tx.ReadWriteBucket(store.pfxChainKey)
					markers := chainBucket.NestedReadWriteBucket(
						sweepOfferIndexKey,
					)
					if !nested {
						return markers.Put(key, []byte{})
					}
					if err := markers.Delete(key); err != nil {
						return err
					}
					_, err := markers.CreateBucketIfNotExists(key)
					return err
				}, func() {},
			))
			_, err = store.BeginOutbound([]*wire.MsgTx{
				outboundTestTx(kid.OutPoint()),
			})
			require.ErrorIs(t, err, ErrSweepOfferUnresolved)
		})
	}
}

func TestNurseryOutboundExactAttemptDrainsBeforeRetirement(t *testing.T) {
	db, store, kid, admission, marked := testAcceptedNurseryOffer(t)
	unmarked := outboundTestTx(wire.OutPoint{
		Hash: chainhash.Hash{99}, Index: 1,
	})
	type admitted struct {
		release func()
		err     error
	}
	send := make(chan admitted, 1)
	done := make(chan error, 1)
	resume := make(chan struct{})
	defer func() {
		select {
		case <-resume:
		default:
			close(resume)
		}
	}()
	go func() {
		done <- store.WithMarkerLinkedPublishIntent(
			marked, []sweep.NurseryAdmission{admission},
			func(copy *wire.MsgTx) error {
				_, err := sweep.FetchPublishIntentRecord(
					db, copy.TxHash(),
				)
				if err != nil {
					send <- admitted{err: err}
					return err
				}
				release, err := store.BeginOutbound([]*wire.MsgTx{copy})
				send <- admitted{release: release, err: err}
				<-resume
				return err
			},
		)
	}()
	var permit admitted
	select {
	case permit = <-send:
		require.NoError(t, permit.err)
		require.NotNil(t, permit.release)
	case <-time.After(5 * time.Second):
		t.Fatal("current attempt did not reach outbound gate")
	}
	defer func() {
		if permit.release != nil {
			permit.release()
		}
	}()

	secondRelease, err := store.BeginOutbound([]*wire.MsgTx{marked})
	require.NoError(t, err)
	defer func() {
		if secondRelease != nil {
			secondRelease()
		}
	}()
	changed := marked.Copy()
	changed.TxIn[0].Witness = wire.TxWitness{[]byte{1}}
	require.Equal(t, marked.TxHash(), changed.TxHash())
	_, err = store.BeginOutbound([]*wire.MsgTx{changed})
	require.ErrorIs(t, err, ErrSweepOfferUnresolved)
	_, err = store.BeginOutbound([]*wire.MsgTx{marked, unmarked})
	require.ErrorIs(t, err, ErrSweepOfferUnresolved)
	unmarkedRelease, err := store.BeginOutbound([]*wire.MsgTx{unmarked})
	require.NoError(t, err)
	unmarkedRelease()
	close(resume)
	key, err := outboundTxKey(marked)
	require.NoError(t, err)
	deadline := time.After(5 * time.Second)
	for {
		store.authMu.Lock()
		authority := store.outboundAuth[key]
		closing := authority != nil && authority.closing
		store.authMu.Unlock()
		if closing {
			break
		}
		select {
		case <-deadline:
			t.Fatal("current attempt did not enter drain")
		case <-time.After(time.Millisecond):
		}
	}
	_, err = store.BeginOutbound([]*wire.MsgTx{marked})
	require.ErrorIs(t, err, ErrSweepOfferUnresolved)
	select {
	case err := <-done:
		t.Fatalf("attempt retired before Core send release: %v", err)
	default:
	}

	outpoint := kid.OutPoint()
	retired := make(chan error, 1)
	go func() {
		retired <- store.RevertKinderToPreschool(
			kid.OriginChanPoint(), &outpoint,
		)
	}()
	permit.release()
	permit.release = nil
	select {
	case err := <-done:
		t.Fatalf("attempt retired with a second Core send active: %v", err)
	default:
	}
	secondRelease()
	secondRelease = nil
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("current attempt did not drain")
	}
	select {
	case err := <-retired:
		require.ErrorIs(t, err, ErrSweepOfferUnresolved)
	case <-time.After(5 * time.Second):
		t.Fatal("retirement did not finish")
	}
	_, err = store.BeginOutbound([]*wire.MsgTx{marked})
	require.ErrorIs(t, err, ErrSweepOfferUnresolved)
}

func TestNurseryOutboundCallbackErrorClosesPermit(t *testing.T) {
	db, store, _, admission, marked := testAcceptedNurseryOffer(t)
	attemptErr := errors.New("send failed")
	err := store.WithMarkerLinkedPublishIntent(
		marked, []sweep.NurseryAdmission{admission},
		func(copy *wire.MsgTx) error {
			release, err := store.BeginOutbound([]*wire.MsgTx{copy})
			if err != nil {
				return err
			}
			release()
			return attemptErr
		},
	)
	require.ErrorIs(t, err, attemptErr)
	_, err = sweep.FetchPublishIntentRecord(db, marked.TxHash())
	require.NoError(t, err)
	_, err = store.BeginOutbound([]*wire.MsgTx{marked})
	require.ErrorIs(t, err, ErrSweepOfferUnresolved)
}

func TestNurseryOutboundCallbackPanicClosesPermit(t *testing.T) {
	_, store, _, admission, marked := testAcceptedNurseryOffer(t)
	func() {
		defer func() {
			require.Equal(t, "attempt panic", recover())
		}()
		_ = store.WithMarkerLinkedPublishIntent(
			marked, []sweep.NurseryAdmission{admission},
			func(copy *wire.MsgTx) error {
				release, err := store.BeginOutbound(
					[]*wire.MsgTx{copy},
				)
				require.NoError(t, err)
				release()
				panic("attempt panic")
			},
		)
	}()
	key, err := outboundTxKey(marked)
	require.NoError(t, err)
	store.authMu.Lock()
	_, active := store.outboundAuth[key]
	store.authMu.Unlock()
	require.False(t, active)
	require.True(t, store.offerMu.TryLock())
	store.offerMu.Unlock()
	_, err = store.BeginOutbound([]*wire.MsgTx{marked})
	require.ErrorIs(t, err, ErrSweepOfferUnresolved)
}

func TestNurseryTaggedSuspensionDrainsAttempt(t *testing.T) {
	_, store, _, admission, marked := testAcceptedNurseryOffer(t)
	unmarked := outboundTestTx(wire.OutPoint{
		Hash: chainhash.Hash{99}, Index: 1,
	})
	entered := make(chan error, 1)
	resume := make(chan struct{})
	defer func() {
		select {
		case <-resume:
		default:
			close(resume)
		}
	}()
	attemptDone := make(chan error, 1)
	go func() {
		attemptDone <- store.WithMarkerLinkedPublishIntent(
			marked, []sweep.NurseryAdmission{admission},
			func(copy *wire.MsgTx) error {
				release, err := store.BeginOutbound(
					[]*wire.MsgTx{copy},
				)
				entered <- err
				if err != nil {
					return err
				}
				<-resume
				release()
				return nil
			},
		)
	}()
	select {
	case err := <-entered:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("tagged attempt did not enter outbound gate")
	}

	drained := make(chan struct{})
	go func() {
		store.LatchTaggedOutbound()
		store.DrainTaggedOutbound()
		close(drained)
	}()
	require.Eventually(t, store.taggedSuspended.Load,
		5*time.Second, time.Millisecond)
	_, err := store.BeginOutbound([]*wire.MsgTx{marked})
	require.ErrorIs(t, err, ErrSweepOfferUnresolved)
	unmarkedRelease, err := store.BeginOutbound([]*wire.MsgTx{unmarked})
	require.NoError(t, err)
	unmarkedRelease()
	select {
	case <-drained:
		t.Fatal("suspension drained while tagged send was active")
	default:
	}
	close(resume)
	select {
	case err := <-attemptDone:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("tagged attempt did not finish")
	}
	select {
	case <-drained:
	case <-time.After(5 * time.Second):
		t.Fatal("suspension did not drain")
	}
	_, err = store.BeginOutbound([]*wire.MsgTx{marked})
	require.ErrorIs(t, err, ErrSweepOfferUnresolved)
}

func TestNurseryTaggedSuspensionPreventsJournal(t *testing.T) {
	db, store, _, admission, marked := testAcceptedNurseryOffer(t)
	store.LatchTaggedOutbound()
	called := false
	err := store.WithMarkerLinkedPublishIntent(
		marked, []sweep.NurseryAdmission{admission},
		func(*wire.MsgTx) error {
			called = true
			return nil
		},
	)
	require.ErrorIs(t, err, ErrSweepOfferUnresolved)
	require.False(t, called)
	_, err = sweep.FetchPublishIntentRecord(db, marked.TxHash())
	require.ErrorIs(t, err, sweep.ErrPublishIntentNotFound)
}
