package contractcourt

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/wire"
	"github.com/lightningnetwork/lnd/chainio"
	"github.com/lightningnetwork/lnd/chainntnfs"
	"github.com/lightningnetwork/lnd/channeldb"
	"github.com/lightningnetwork/lnd/fn/v2"
	"github.com/lightningnetwork/lnd/input"
	"github.com/lightningnetwork/lnd/kvdb"
	"github.com/lightningnetwork/lnd/lnwallet/chainfee"
	"github.com/lightningnetwork/lnd/sweep"
	"github.com/stretchr/testify/require"
)

func testKindergartenSweepOfferAt(t *testing.T, lastGraduated uint32) (
	*channeldb.DB,
	*NurseryStore, kidOutput) {

	t.Helper()
	db := channeldb.OpenForTesting(t, t.TempDir())
	store, err := NewNurseryStore(&chainHash, db)
	require.NoError(t, err)
	kid := kidOutputs[0]
	kid.witnessType = input.HtlcAcceptedSuccessSecondLevel
	kid.isHtlc = true
	kid.blocksToMaturity = 144
	kid.SetConfHeight(0)
	require.NoError(t, store.Incubate([]kidOutput{kid}, nil))
	kid.SetConfHeight(2125)
	require.NoError(t, store.PreschoolToKinder(&kid, lastGraduated))
	return db, store, kid
}

func testKindergartenSweepOffer(t *testing.T) (*channeldb.DB,
	*NurseryStore, kidOutput) {

	return testKindergartenSweepOfferAt(t, 0)
}

func testAcceptedNurseryOffer(t *testing.T) (*channeldb.DB,
	*NurseryStore, kidOutput, sweep.NurseryAdmission, *wire.MsgTx) {

	t.Helper()
	db, store, kid := testKindergartenSweepOffer(t)
	// This fixture uses a synthetic outpoint rather than a mineable source
	// transaction. Keep store/lock tests independent of chain inclusion.
	store.canonicalCheck = func([]canonicalNurseryOffer) error { return nil }
	marker, err := store.CreateSweepOffer(&kid, chainhash.Hash{5})
	require.NoError(t, err)
	admission := sweep.NurseryAdmission{
		OutPoint: kid.OutPoint(), Generation: marker.Generation,
		Token: marker.AdmissionToken,
	}
	require.NoError(t, store.AcknowledgeSweeperAdmission(admission))
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: kid.OutPoint()})
	tx.AddTxOut(&wire.TxOut{Value: 1000, PkScript: []byte{0x51}})
	return db, store, kid, admission, tx
}

// TestSweeperCollectorAcceptsFreshStoreOffer joins the real nursery store to
// the collector callback. A wrong token must leave the collector free to
// accept the exact first offer, which alone permits a linked journal intent.
func TestSweeperCollectorAcceptsFreshStoreOffer(t *testing.T) {
	db, store, kid := testKindergartenSweepOffer(t)
	marker, err := store.CreateSweepOffer(&kid, chainhash.Hash{5})
	require.NoError(t, err)
	admission := sweep.NurseryAdmission{
		OutPoint: marker.OutPoint, Generation: marker.Generation,
		Token: marker.AdmissionToken,
	}
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: kid.OutPoint()})
	tx.AddTxOut(&wire.TxOut{Value: 1000, PkScript: []byte{0x51}})
	require.ErrorIs(t, store.RecordMarkerLinkedPublishIntent(
		tx, []sweep.NurseryAdmission{admission},
	), ErrSweepOfferUnresolved)

	inp := &input.MockInput{}
	defer inp.AssertExpectations(t)
	inp.On("OutPoint").Return(kid.OutPoint()).Maybe()
	inp.On("SignDesc").Return(&input.SignDescriptor{
		Output: &wire.TxOut{Value: 1000, PkScript: []byte{0x51}},
	}).Maybe()
	inp.On("RequiredLockTime").Return(uint32(0), false).Maybe()
	inp.On("WitnessType").Return(input.CommitmentTimeLock).Maybe()
	inp.On("BlocksToMaturity").Return(uint32(144)).Maybe()
	inp.On("HeightHint").Return(uint32(2125)).Maybe()
	inp.On("UnconfParent").Return(nil).Maybe()
	sweeper := sweep.New(&sweep.UtxoSweeperConfig{
		Notifier:             sweep.NewMockNotifier(t),
		FeeEstimator:         chainfee.NewStaticEstimator(12500, 0),
		NoDeadlineConfTarget: 6,
		OnNurseryAdmission:   store.AcknowledgeSweeperAdmission,
	})
	require.NoError(t, sweeper.Start(chainio.NewBeat(
		chainntnfs.BlockEpoch{Height: 2125},
	)))
	defer func() { require.NoError(t, sweeper.Stop()) }()

	wrong := admission
	wrong.Token = chainhash.Hash{9}
	result, err := sweeper.SweepInput(inp, sweep.Params{
		NurseryGeneration: fn.Some(wrong.Generation),
		AdmissionToken:    fn.Some(wrong.Token),
	})
	require.ErrorIs(t, err, sweep.ErrSweepAdmissionUncertain)
	require.Nil(t, result)
	require.ErrorIs(t, store.RecordMarkerLinkedPublishIntent(
		tx, []sweep.NurseryAdmission{admission},
	), ErrSweepOfferUnresolved)
	_, err = sweep.FetchPublishIntentRecord(db, tx.TxHash())
	require.ErrorIs(t, err, sweep.ErrPublishIntentNotFound)

	result, err = sweeper.SweepInput(inp, sweep.Params{
		NurseryGeneration: fn.Some(admission.Generation),
		AdmissionToken:    fn.Some(admission.Token),
	})
	require.NoError(t, err)
	require.NotNil(t, result)
	require.NoError(t, store.RecordMarkerLinkedPublishIntent(
		tx, []sweep.NurseryAdmission{admission},
	))
	require.NoError(t, sweep.CheckPublishIntentJournal(db))
}

// TestCreateSweepOfferHandoffIdentity permits a first-process handoff only
// from a newly committed marker, never from a fetch or a replay after reopen.
func TestCreateSweepOfferHandoffIdentity(t *testing.T) {
	db, store, kid := testKindergartenSweepOffer(t)
	blockHash := chainhash.Hash{5}
	created, err := store.CreateSweepOffer(&kid, blockHash)
	require.NoError(t, err)
	require.NotNil(t, created)
	require.NotEqual(t, chainhash.Hash{}, created.Generation)
	require.NotEqual(t, chainhash.Hash{}, created.AdmissionToken)
	stored, err := store.FetchSweepOffer(kid.OutPoint())
	require.NoError(t, err)
	require.Equal(t, stored, created)
	admission := sweep.NurseryAdmission{
		OutPoint: created.OutPoint, Generation: created.Generation,
		Token: created.AdmissionToken,
	}
	require.NoError(t, store.AcknowledgeSweeperAdmission(admission))
	require.ErrorIs(t, store.AcknowledgeSweeperAdmission(admission),
		ErrSweepOfferUnresolved)

	replayed, err := store.CreateSweepOffer(&kid, blockHash)
	require.ErrorIs(t, err, ErrSweepOfferReplay)
	require.Nil(t, replayed)
	path := db.Path()
	require.NoError(t, db.Close())
	db = channeldb.OpenForTesting(t, path)
	store, err = NewNurseryStore(&chainHash, db)
	require.NoError(t, err)
	replayed, err = store.CreateSweepOffer(&kid, blockHash)
	require.ErrorIs(t, err, ErrSweepOfferReplay)
	require.Nil(t, replayed)
	stored, err = store.FetchSweepOffer(kid.OutPoint())
	require.NoError(t, err)
	require.Equal(t, created, stored)

	kid.SetConfHeight(2126)
	replayed, err = store.CreateSweepOffer(&kid, blockHash)
	require.Error(t, err)
	require.Nil(t, replayed)
}

// TestRecordSweepOfferDoesNotAuthorizeHandoff keeps a persisted marker read
// from granting publication authority to a marker-only caller.
func TestRecordSweepOfferDoesNotAuthorizeHandoff(t *testing.T) {
	db, store, kid := testKindergartenSweepOffer(t)
	require.NoError(t, store.RecordSweepOffer(&kid, chainhash.Hash{5}))
	marker, err := store.FetchSweepOffer(kid.OutPoint())
	require.NoError(t, err)
	require.ErrorIs(t, store.AcknowledgeSweeperAdmission(
		sweep.NurseryAdmission{OutPoint: kid.OutPoint(),
			Generation: marker.Generation,
			Token:      marker.AdmissionToken}), ErrSweepOfferUnresolved)
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: kid.OutPoint()})
	tx.AddTxOut(&wire.TxOut{Value: 1000, PkScript: []byte{0x51}})
	require.ErrorIs(t, store.RecordMarkerLinkedPublishIntent(
		tx, []sweep.NurseryAdmission{{
			OutPoint: kid.OutPoint(), Generation: marker.Generation,
			Token: marker.AdmissionToken,
		}},
	), ErrSweepOfferUnresolved)
	_, err = sweep.FetchPublishIntentRecord(db, tx.TxHash())
	require.ErrorIs(t, err, sweep.ErrPublishIntentNotFound)
}

// TestRevokedOfferCannotBeAcknowledged keeps a marker uncertain after its
// fresh in-memory authority is revoked before collector acceptance.
func TestRevokedOfferCannotBeAcknowledged(t *testing.T) {
	_, store, kid := testKindergartenSweepOffer(t)
	marker, err := store.CreateSweepOffer(&kid, chainhash.Hash{5})
	require.NoError(t, err)
	admission := sweep.NurseryAdmission{
		OutPoint: kid.OutPoint(), Generation: marker.Generation,
		Token: marker.AdmissionToken,
	}
	require.NoError(t, store.RevokeSweepOfferAdmission(admission))
	require.ErrorIs(t, store.AcknowledgeSweeperAdmission(admission),
		ErrSweepOfferUnresolved)
	require.ErrorIs(t, store.CheckNoSweepOffers(),
		ErrSweepOfferUnresolved)
}

// TestReorgAttemptRetiresAcceptedOffer keeps a failed marked-output rollback
// from leaving this process able to add another linked replacement intent.
func TestReorgAttemptRetiresAcceptedOffer(t *testing.T) {
	db, store, kid := testKindergartenSweepOffer(t)
	marker, err := store.CreateSweepOffer(&kid, chainhash.Hash{5})
	require.NoError(t, err)
	admission := sweep.NurseryAdmission{
		OutPoint: kid.OutPoint(), Generation: marker.Generation,
		Token: marker.AdmissionToken,
	}
	require.NoError(t, store.AcknowledgeSweeperAdmission(admission))
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: kid.OutPoint()})
	tx.AddTxOut(&wire.TxOut{Value: 1000, PkScript: []byte{0x51}})
	require.NoError(t, store.RecordMarkerLinkedPublishIntent(
		tx, []sweep.NurseryAdmission{admission},
	))
	outpoint := kid.OutPoint()
	require.ErrorIs(t, store.RevertKinderToPreschool(
		kid.OriginChanPoint(), &outpoint,
	), ErrSweepOfferUnresolved)
	require.ErrorIs(t, store.RevokeSweepOfferAdmission(admission),
		ErrSweepOfferUnresolved)
	replacement := tx.Copy()
	replacement.LockTime = 1
	require.ErrorIs(t, store.RecordMarkerLinkedPublishIntent(
		replacement, []sweep.NurseryAdmission{admission},
	), ErrSweepOfferUnresolved)
	_, err = sweep.FetchPublishIntentRecord(db, replacement.TxHash())
	require.ErrorIs(t, err, sweep.ErrPublishIntentNotFound)
	retained, err := store.FetchSweepOffer(outpoint)
	require.NoError(t, err)
	require.Equal(t, marker, retained)
}

// TestGraduationRetiresAcceptedOffer keeps a terminal nursery result from
// retaining this instance's accepted authority or erasing its marker.
func TestGraduationRetiresAcceptedOffer(t *testing.T) {
	_, store, kid := testKindergartenSweepOffer(t)
	marker, err := store.CreateSweepOffer(&kid, chainhash.Hash{5})
	require.NoError(t, err)
	admission := sweep.NurseryAdmission{
		OutPoint: kid.OutPoint(), Generation: marker.Generation,
		Token: marker.AdmissionToken,
	}
	require.NoError(t, store.AcknowledgeSweeperAdmission(admission))
	require.NoError(t, store.GraduateKinder(2269, &kid))
	require.ErrorIs(t, store.RevokeSweepOfferAdmission(admission),
		ErrSweepOfferUnresolved)
	retained, err := store.FetchSweepOffer(kid.OutPoint())
	require.NoError(t, err)
	require.Equal(t, marker, retained)
	require.ErrorIs(t, store.CheckNoSweepOffers(),
		ErrSweepOfferUnresolved)
}

// TestOfferCreationSerializesWithRetirement covers transition-before-create
// deterministically, then overlaps both calls. The neighboring retirement
// tests cover create-before-transition. No completed state change may leave
// fresh in-memory publication authority.
func TestOfferCreationSerializesWithRetirement(t *testing.T) {
	for _, tc := range []struct {
		name       string
		transition func(*NurseryStore, *kidOutput) error
	}{
		{"reorg", func(store *NurseryStore, kid *kidOutput) error {
			outpoint := kid.OutPoint()
			return store.RevertKinderToPreschool(
				kid.OriginChanPoint(), &outpoint,
			)
		}},
		{"graduation", func(store *NurseryStore, kid *kidOutput) error {
			return store.GraduateKinder(2269, kid)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, store, kid := testKindergartenSweepOffer(t)
			require.NoError(t, tc.transition(store, &kid))
			offer, err := store.CreateSweepOffer(
				&kid, chainhash.Hash{5},
			)
			require.Error(t, err)
			require.Nil(t, offer)

			for i := 0; i < 10; i++ {
				_, store, kid := testKindergartenSweepOffer(t)
				type createResult struct {
					offer *NurserySweepOffer
					err   error
				}
				start := make(chan struct{})
				created := make(chan createResult, 1)
				transitioned := make(chan error, 1)
				go func() {
					<-start
					offer, err := store.CreateSweepOffer(
						&kid, chainhash.Hash{5},
					)
					created <- createResult{offer, err}
				}()
				go func() {
					<-start
					transitioned <- tc.transition(store, &kid)
				}()
				close(start)
				creation := <-created
				transitionErr := <-transitioned
				if creation.offer == nil {
					require.Error(t, creation.err)
					require.NoError(t, transitionErr)
				} else {
					require.NoError(t, creation.err)
					if tc.name == "reorg" {
						require.ErrorIs(t, transitionErr,
							ErrSweepOfferUnresolved)
					} else {
						require.NoError(t, transitionErr)
					}
				}
				store.offerMu.RLock()
				_, active := store.currentOffers[kid.OutPoint()]
				store.offerMu.RUnlock()
				require.False(t, active, "iteration %d", i)
			}
		})
	}
}

// TestNurserySweepOfferRecord verifies that a may-have-been-offered marker
// survives reopening and cannot be overwritten by a later block identity.
func TestNurserySweepOfferRecord(t *testing.T) {
	db, store, kid := testKindergartenSweepOffer(t)
	require.NoError(t, store.CheckNoSweepOffers())
	blockHash := chainhash.Hash{5}
	require.NoError(t, store.RecordSweepOffer(&kid, blockHash))
	require.ErrorIs(t, store.CheckNoSweepOffers(),
		ErrSweepOfferUnresolved)
	marker, err := store.FetchSweepOffer(kid.OutPoint())
	require.NoError(t, err)
	require.Equal(t, kid.OutPoint(), marker.OutPoint)
	require.Equal(t, *kid.OriginChanPoint(), marker.ChanPoint)
	require.Equal(t, uint32(2125), marker.ConfHeight)
	require.Equal(t, uint32(2269), marker.ClassHeight)
	require.Equal(t, blockHash, marker.ConfBlock)
	require.NotEqual(t, [32]byte{}, marker.KidDigest)
	require.NotEqual(t, chainhash.Hash{}, marker.Generation)
	require.NotEqual(t, chainhash.Hash{}, marker.AdmissionToken)
	generation, token := marker.Generation, marker.AdmissionToken
	require.ErrorIs(t, store.RecordSweepOffer(
		&kid, blockHash,
	), ErrSweepOfferReplay)

	require.ErrorIs(t, store.RecordSweepOffer(
		&kid, chainhash.Hash{6},
	), ErrSweepOfferExists)
	marker, err = store.FetchSweepOffer(kid.OutPoint())
	require.NoError(t, err)
	require.Equal(t, blockHash, marker.ConfBlock)
	require.Equal(t, generation, marker.Generation)
	require.Equal(t, token, marker.AdmissionToken)

	path := db.Path()
	require.NoError(t, db.Close())
	db = channeldb.OpenForTesting(t, path)
	reopened, err := NewNurseryStore(&chainHash, db)
	require.NoError(t, err)
	marker, err = reopened.FetchSweepOffer(kid.OutPoint())
	require.NoError(t, err)
	require.Equal(t, blockHash, marker.ConfBlock)
	require.Equal(t, uint32(2269), marker.ClassHeight)
	require.Equal(t, generation, marker.Generation)
	require.Equal(t, token, marker.AdmissionToken)
	require.ErrorIs(t, reopened.RecordSweepOffer(
		&kid, blockHash,
	), ErrSweepOfferReplay)
	require.ErrorIs(t, reopened.CheckNoSweepOffers(),
		ErrSweepOfferUnresolved)
}

// TestNurseryMarkerLinkedIntent checks that marker validation and exact
// transaction publication history survives restart, while a reopened store
// cannot authorize a new replacement from the persisted token alone.
func TestNurseryMarkerLinkedIntent(t *testing.T) {
	db, store, kid := testKindergartenSweepOffer(t)
	marker, err := store.CreateSweepOffer(&kid, chainhash.Hash{5})
	require.NoError(t, err)
	admission := sweep.NurseryAdmission{
		OutPoint: kid.OutPoint(), Generation: marker.Generation,
		Token: marker.AdmissionToken,
	}
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: kid.OutPoint(),
		Witness: wire.TxWitness{[]byte{1}}})
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{8}, Index: 1,
	}})
	tx.AddTxOut(&wire.TxOut{Value: 1000, PkScript: []byte{0x51}})
	require.ErrorIs(t, store.RecordMarkerLinkedPublishIntent(
		tx, []sweep.NurseryAdmission{admission},
	), ErrSweepOfferUnresolved)
	_, err = sweep.FetchPublishIntentRecord(db, tx.TxHash())
	require.ErrorIs(t, err, sweep.ErrPublishIntentNotFound)
	require.NoError(t, store.AcknowledgeSweeperAdmission(admission))
	require.NoError(t, store.RecordMarkerLinkedPublishIntent(
		tx, []sweep.NurseryAdmission{admission},
	))
	require.NoError(t, sweep.CheckPublishIntentJournal(db))
	replacement := tx.Copy()
	replacement.LockTime = 1
	require.NoError(t, store.RecordMarkerLinkedPublishIntent(
		replacement, []sweep.NurseryAdmission{admission},
	))
	stale := admission
	stale.Generation = chainhash.Hash{9}
	require.ErrorIs(t, store.RecordMarkerLinkedPublishIntent(
		tx, []sweep.NurseryAdmission{stale},
	), ErrSweepOfferUnresolved)
	require.ErrorIs(t, store.RecordMarkerLinkedPublishIntent(tx, nil),
		ErrSweepOfferUnresolved)
	wrong := admission
	wrong.Token = chainhash.Hash{10}
	require.ErrorIs(t, store.RevokeSweepOfferAdmission(wrong),
		ErrSweepOfferUnresolved)
	require.NoError(t, store.RevokeSweepOfferAdmission(admission))
	afterRevoke := replacement.Copy()
	afterRevoke.LockTime = 3
	require.ErrorIs(t, store.RecordMarkerLinkedPublishIntent(
		afterRevoke, []sweep.NurseryAdmission{admission},
	), ErrSweepOfferUnresolved)
	_, err = sweep.FetchPublishIntentRecord(db, afterRevoke.TxHash())
	require.ErrorIs(t, err, sweep.ErrPublishIntentNotFound)

	path := db.Path()
	require.NoError(t, db.Close())
	db = channeldb.OpenForTesting(t, path)
	store, err = NewNurseryStore(&chainHash, db)
	require.NoError(t, err)
	record, err := sweep.FetchPublishIntentRecord(db, tx.TxHash())
	require.NoError(t, err)
	require.Equal(t, []sweep.NurseryAdmission{admission},
		record.NurseryAdmissions)
	var original, persisted bytes.Buffer
	require.NoError(t, tx.Serialize(&original))
	require.NoError(t, record.Tx.Serialize(&persisted))
	require.Equal(t, original.Bytes(), persisted.Bytes())

	_, err = sweep.FetchPublishIntentRecord(db, tx.TxHash())
	require.NoError(t, err)
	_, err = sweep.FetchPublishIntentRecord(db, replacement.TxHash())
	require.NoError(t, err)
	require.NoError(t, sweep.CheckPublishIntentJournal(db))

	afterReopen := replacement.Copy()
	afterReopen.LockTime = 2
	require.ErrorIs(t, store.RecordMarkerLinkedPublishIntent(
		afterReopen, []sweep.NurseryAdmission{admission},
	), ErrSweepOfferUnresolved)
	_, err = sweep.FetchPublishIntentRecord(db, afterReopen.TxHash())
	require.ErrorIs(t, err, sweep.ErrPublishIntentNotFound)
}

// TestWithMarkerLinkedPublishIntentSerializesRetirement checks that the
// journal is committed before the callback and that the callback holds the
// current-offer read permit. A rollback then retires the offer afterward.
func TestWithMarkerLinkedPublishIntentSerializesRetirement(t *testing.T) {
	db, store, kid, admission, tx := testAcceptedNurseryOffer(t)
	entered := make(chan struct{})
	release := make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	attemptDone := make(chan error, 1)
	go func() {
		attemptDone <- store.WithMarkerLinkedPublishIntent(
			tx, []sweep.NurseryAdmission{admission},
			func(copy *wire.MsgTx) error {
				if copy == tx || copy.TxHash() != tx.TxHash() {
					return errors.New("attempt received different tx")
				}
				if store.offerMu.TryLock() {
					store.offerMu.Unlock()
					return errors.New("attempt ran without offer permit")
				}
				close(entered)
				<-release
				return nil
			},
		)
	}()
	select {
	case <-entered:
	case err := <-attemptDone:
		t.Fatalf("attempt returned before callback: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("attempt did not reach callback")
	}
	_, err := sweep.FetchPublishIntentRecord(db, tx.TxHash())
	require.NoError(t, err)
	outpoint := kid.OutPoint()
	revertDone := make(chan error, 1)
	go func() {
		revertDone <- store.RevertKinderToPreschool(
			kid.OriginChanPoint(), &outpoint,
		)
	}()
	close(release)
	select {
	case err := <-attemptDone:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("publication attempt did not finish")
	}
	select {
	case err := <-revertDone:
		require.ErrorIs(t, err, ErrSweepOfferUnresolved)
	case <-time.After(5 * time.Second):
		t.Fatal("rollback did not finish")
	}
	replacement := tx.Copy()
	replacement.LockTime = 1
	require.ErrorIs(t, store.RecordMarkerLinkedPublishIntent(
		replacement, []sweep.NurseryAdmission{admission},
	), ErrSweepOfferUnresolved)
}

// TestWithMarkerLinkedPublishIntentKeepsUncertainJournal records the intent
// before a failed attempt, while a prior retirement cannot run the callback.
func TestWithMarkerLinkedPublishIntentKeepsUncertainJournal(t *testing.T) {
	t.Run("callback error", func(t *testing.T) {
		db, store, _, admission, tx := testAcceptedNurseryOffer(t)
		attemptErr := errors.New("publication attempt failed")
		err := store.WithMarkerLinkedPublishIntent(
			tx, []sweep.NurseryAdmission{admission},
			func(*wire.MsgTx) error { return attemptErr },
		)
		require.ErrorIs(t, err, attemptErr)
		_, err = sweep.FetchPublishIntentRecord(db, tx.TxHash())
		require.NoError(t, err)
		require.NoError(t, sweep.CheckPublishIntentJournal(db))
	})
	t.Run("retired first", func(t *testing.T) {
		db, store, kid, admission, tx := testAcceptedNurseryOffer(t)
		outpoint := kid.OutPoint()
		require.ErrorIs(t, store.RevertKinderToPreschool(
			kid.OriginChanPoint(), &outpoint,
		), ErrSweepOfferUnresolved)
		called := false
		require.ErrorIs(t, store.WithMarkerLinkedPublishIntent(
			tx, []sweep.NurseryAdmission{admission},
			func(*wire.MsgTx) error {
				called = true
				return nil
			},
		), ErrSweepOfferUnresolved)
		require.False(t, called)
		_, err := sweep.FetchPublishIntentRecord(db, tx.TxHash())
		require.ErrorIs(t, err, sweep.ErrPublishIntentNotFound)
		require.ErrorIs(t, store.WithMarkerLinkedPublishIntent(
			tx, []sweep.NurseryAdmission{admission}, nil,
		), ErrSweepOfferUnresolved)
	})
}

// TestNurseryMarkerLinkedIntentBatchScan checks two independently marked
// inputs in one batch and refuses a nested nursery state for an unmarked one.
func TestNurseryMarkerLinkedIntentBatchScan(t *testing.T) {
	db, store, first := testKindergartenSweepOffer(t)
	second := kidOutputs[1]
	second.witnessType = input.HtlcAcceptedSuccessSecondLevel
	second.isHtlc = true
	second.blocksToMaturity = 144
	second.SetConfHeight(0)
	require.NoError(t, store.Incubate([]kidOutput{second}, nil))
	second.SetConfHeight(2125)
	require.NoError(t, store.PreschoolToKinder(&second, 0))
	inputs := []kidOutput{first, second}
	var admissions []sweep.NurseryAdmission
	tx := wire.NewMsgTx(2)
	for _, kid := range inputs {
		marker, err := store.CreateSweepOffer(&kid,
			chainhash.Hash{5})
		require.NoError(t, err)
		admissions = append(admissions, sweep.NurseryAdmission{
			OutPoint: kid.OutPoint(), Generation: marker.Generation,
			Token: marker.AdmissionToken,
		})
		require.NoError(t, store.AcknowledgeSweeperAdmission(
			admissions[len(admissions)-1]))
		tx.AddTxIn(&wire.TxIn{PreviousOutPoint: kid.OutPoint()})
	}
	tx.AddTxOut(&wire.TxOut{Value: 1000, PkScript: []byte{0x51}})
	require.NoError(t, store.RecordMarkerLinkedPublishIntent(
		tx, admissions,
	))
	record, err := sweep.FetchPublishIntentRecord(db, tx.TxHash())
	require.NoError(t, err)
	require.ElementsMatch(t, admissions, record.NurseryAdmissions)

	third := wire.OutPoint{Hash: chainhash.Hash{9}, Index: 3}
	key, err := prefixOutputKey(kndrPrefix, third)
	require.NoError(t, err)
	require.NoError(t, kvdb.Update(db, func(dbtx kvdb.RwTx) error {
		bucket := store.getChannelBucketWrite(dbtx,
			first.OriginChanPoint())
		_, err := bucket.CreateBucket(key)
		return err
	}, func() {}))
	withThird := tx.Copy()
	withThird.AddTxIn(&wire.TxIn{PreviousOutPoint: third})
	require.ErrorIs(t, store.RecordMarkerLinkedPublishIntent(
		withThird, admissions,
	), ErrSweepOfferUnresolved)
	_, err = sweep.FetchPublishIntentRecord(db, withThird.TxHash())
	require.ErrorIs(t, err, sweep.ErrPublishIntentNotFound)

	duplicate := tx.Copy()
	duplicate.AddTxIn(&wire.TxIn{PreviousOutPoint: first.OutPoint()})
	require.ErrorIs(t, store.RecordMarkerLinkedPublishIntent(
		duplicate, admissions,
	), ErrSweepOfferUnresolved)
}

// TestNurseryMarkerLinkedIntentRejectsUnmarkedInput verifies that a signed
// kindergarten input cannot hide behind another tagged input in a batch.
func TestNurseryMarkerLinkedIntentRejectsUnmarkedInput(t *testing.T) {
	db, store, kid := testKindergartenSweepOffer(t)
	marker, err := store.CreateSweepOffer(&kid, chainhash.Hash{5})
	require.NoError(t, err)
	require.NoError(t, store.AcknowledgeSweeperAdmission(
		sweep.NurseryAdmission{OutPoint: kid.OutPoint(),
			Generation: marker.Generation,
			Token:      marker.AdmissionToken}))
	other := kidOutputs[1]
	other.SetConfHeight(0)
	require.NoError(t, store.Incubate([]kidOutput{other}, nil))
	other.SetConfHeight(2125)
	require.NoError(t, store.PreschoolToKinder(&other, 0))
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: kid.OutPoint()})
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: other.OutPoint()})
	tx.AddTxOut(&wire.TxOut{Value: 1000, PkScript: []byte{0x51}})
	require.ErrorIs(t, store.RecordMarkerLinkedPublishIntent(tx,
		[]sweep.NurseryAdmission{{OutPoint: kid.OutPoint(),
			Generation: marker.Generation,
			Token:      marker.AdmissionToken}}), ErrSweepOfferUnresolved)
	_, err = sweep.FetchPublishIntentRecord(db, tx.TxHash())
	require.ErrorIs(t, err, sweep.ErrPublishIntentNotFound)
}

// TestNurseryMarkerLinkedIntentRejectsNestedMarker prevents a malformed
// marker bucket from making an untagged signed input look like wallet input.
func TestNurseryMarkerLinkedIntentRejectsNestedMarker(t *testing.T) {
	db, store, kid := testKindergartenSweepOffer(t)
	marker, err := store.CreateSweepOffer(&kid, chainhash.Hash{5})
	require.NoError(t, err)
	require.NoError(t, store.AcknowledgeSweeperAdmission(
		sweep.NurseryAdmission{OutPoint: kid.OutPoint(),
			Generation: marker.Generation,
			Token:      marker.AdmissionToken}))
	foreign := wire.OutPoint{Hash: chainhash.Hash{8}, Index: 1}
	key, err := sweepOfferOutpointKey(foreign)
	require.NoError(t, err)
	require.NoError(t, kvdb.Update(db, func(dbtx kvdb.RwTx) error {
		chainBucket := dbtx.ReadWriteBucket(store.pfxChainKey)
		bucket := chainBucket.NestedReadWriteBucket(sweepOfferIndexKey)
		_, err := bucket.CreateBucket(key)
		return err
	}, func() {}))
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: kid.OutPoint()})
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: foreign})
	tx.AddTxOut(&wire.TxOut{Value: 1000, PkScript: []byte{0x51}})
	err = store.RecordMarkerLinkedPublishIntent(tx,
		[]sweep.NurseryAdmission{{OutPoint: kid.OutPoint(),
			Generation: marker.Generation,
			Token:      marker.AdmissionToken}})
	require.ErrorIs(t, err, ErrSweepOfferUnresolved)
	_, err = sweep.FetchPublishIntentRecord(db, tx.TxHash())
	require.ErrorIs(t, err, sweep.ErrPublishIntentNotFound)
}

// TestNurseryMarkerLinkedIntentRejectsStateDrift checks that a marker alone
// cannot authorize publication after nursery rows or indexes diverge.
func TestNurseryMarkerLinkedIntentRejectsStateDrift(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*testing.T, *NurseryStore, kvdb.RwTx,
			*NurserySweepOffer)
	}{
		{
			name: "changed kindergarten bytes",
			mutate: func(t *testing.T, store *NurseryStore,
				dbtx kvdb.RwTx, marker *NurserySweepOffer) {

				key, err := prefixOutputKey(kndrPrefix, marker.OutPoint)
				require.NoError(t, err)
				bucket := store.getChannelBucketWrite(dbtx,
					&marker.ChanPoint)
				value := append([]byte(nil), bucket.Get(key)...)
				value[len(value)-1] ^= 1
				require.NoError(t, bucket.Put(key, value))
			},
		},
		{
			name: "missing class index",
			mutate: func(t *testing.T, store *NurseryStore,
				dbtx kvdb.RwTx, marker *NurserySweepOffer) {

				key, err := prefixOutputKey(kndrPrefix, marker.OutPoint)
				require.NoError(t, err)
				bucket := store.getHeightChanBucketWrite(dbtx,
					marker.ClassHeight, &marker.ChanPoint)
				require.NoError(t, bucket.Delete(key))
			},
		},
		{
			name: "duplicate class index",
			mutate: func(t *testing.T, store *NurseryStore,
				dbtx kvdb.RwTx, marker *NurserySweepOffer) {

				key, err := prefixOutputKey(kndrPrefix, marker.OutPoint)
				require.NoError(t, err)
				bucket, err := store.createHeightChanBucket(dbtx,
					marker.ClassHeight+1, &marker.ChanPoint)
				require.NoError(t, err)
				require.NoError(t, bucket.Put(key, []byte{}))
			},
		},
		{
			name: "foreign channel row",
			mutate: func(t *testing.T, store *NurseryStore,
				dbtx kvdb.RwTx, marker *NurserySweepOffer) {

				key, err := prefixOutputKey(kndrPrefix, marker.OutPoint)
				require.NoError(t, err)
				original := store.getChannelBucketWrite(dbtx,
					&marker.ChanPoint)
				foreign := outPoints[4]
				bucket, err := store.createChannelBucket(dbtx,
					&foreign)
				require.NoError(t, err)
				require.NoError(t, bucket.Put(key,
					original.Get(key)))
			},
		},
		{
			name: "legacy marker",
			mutate: func(t *testing.T, store *NurseryStore,
				dbtx kvdb.RwTx, marker *NurserySweepOffer) {

				key, err := sweepOfferOutpointKey(marker.OutPoint)
				require.NoError(t, err)
				chainBucket := dbtx.ReadWriteBucket(
					store.pfxChainKey)
				bucket := chainBucket.NestedReadWriteBucket(
					sweepOfferIndexKey)
				value := append([]byte(nil),
					bucket.Get(key)[:legacySweepOfferSize]...)
				value[0] = 1
				require.NoError(t, bucket.Put(key, value))
			},
		},
		{
			name: "malformed channel index leaf",
			mutate: func(t *testing.T, store *NurseryStore,
				dbtx kvdb.RwTx, _ *NurserySweepOffer) {

				chainBucket := dbtx.ReadWriteBucket(
					store.pfxChainKey)
				index := chainBucket.NestedReadWriteBucket(
					channelIndexKey)
				require.NoError(t, index.Put([]byte("bad"),
					[]byte{1}))
			},
		},
		{
			name: "malformed height index leaf",
			mutate: func(t *testing.T, store *NurseryStore,
				dbtx kvdb.RwTx, _ *NurserySweepOffer) {

				chainBucket := dbtx.ReadWriteBucket(
					store.pfxChainKey)
				index := chainBucket.NestedReadWriteBucket(
					heightIndexKey)
				require.NoError(t, index.Put([]byte("bad"),
					[]byte{1}))
			},
		},
		{
			name: "malformed height class leaf",
			mutate: func(t *testing.T, store *NurseryStore,
				dbtx kvdb.RwTx, marker *NurserySweepOffer) {

				bucket := store.getHeightBucketWrite(dbtx,
					marker.ClassHeight)
				require.NoError(t, bucket.Put([]byte("bad"),
					[]byte{1}))
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			db, store, kid := testKindergartenSweepOffer(t)
			marker, err := store.CreateSweepOffer(&kid,
				chainhash.Hash{5})
			require.NoError(t, err)
			require.NoError(t, store.AcknowledgeSweeperAdmission(
				sweep.NurseryAdmission{OutPoint: kid.OutPoint(),
					Generation: marker.Generation,
					Token:      marker.AdmissionToken}))
			tx := wire.NewMsgTx(2)
			tx.AddTxIn(&wire.TxIn{
				PreviousOutPoint: kid.OutPoint()})
			tx.AddTxOut(&wire.TxOut{Value: 1000,
				PkScript: []byte{0x51}})
			require.NoError(t, kvdb.Update(db,
				func(dbtx kvdb.RwTx) error {
					test.mutate(t, store, dbtx, marker)
					return nil
				}, func() {}))
			err = store.RecordMarkerLinkedPublishIntent(tx,
				[]sweep.NurseryAdmission{{
					OutPoint:   kid.OutPoint(),
					Generation: marker.Generation,
					Token:      marker.AdmissionToken,
				}})
			require.Error(t, err)
			_, err = sweep.FetchPublishIntentRecord(db, tx.TxHash())
			require.ErrorIs(t, err, sweep.ErrPublishIntentNotFound)
		})
	}
}

// TestLegacySweepOfferRemainsUnresolved keeps old version-one markers readable
// for diagnosis without silently assigning a new admission identity.
func TestLegacySweepOfferRemainsUnresolved(t *testing.T) {
	db, store, kid := testKindergartenSweepOffer(t)
	blockHash := chainhash.Hash{5}
	require.NoError(t, store.RecordSweepOffer(&kid, blockHash))
	key, err := sweepOfferOutpointKey(kid.OutPoint())
	require.NoError(t, err)
	var legacyValue []byte
	require.NoError(t, kvdb.Update(db, func(tx kvdb.RwTx) error {
		chainBucket := tx.ReadWriteBucket(store.pfxChainKey)
		bucket := chainBucket.NestedReadWriteBucket(sweepOfferIndexKey)
		legacyValue = append([]byte(nil),
			bucket.Get(key)[:legacySweepOfferSize]...)
		legacyValue[0] = 1
		return bucket.Put(key, legacyValue)
	}, func() { legacyValue = nil }))

	marker, err := store.FetchSweepOffer(kid.OutPoint())
	require.NoError(t, err)
	require.Equal(t, chainhash.Hash{}, marker.Generation)
	require.Equal(t, chainhash.Hash{}, marker.AdmissionToken)
	require.ErrorIs(t, store.RecordSweepOffer(&kid, blockHash),
		ErrSweepOfferReplay)
	require.ErrorIs(t, store.CheckNoSweepOffers(),
		ErrSweepOfferUnresolved)
	require.NoError(t, kvdb.View(db, func(tx kvdb.RTx) error {
		chainBucket := tx.ReadBucket(store.pfxChainKey)
		bucket := chainBucket.NestedReadBucket(sweepOfferIndexKey)
		require.Equal(t, legacyValue, bucket.Get(key))
		return nil
	}, func() {}))
}

// TestSweepOfferIdentityCorruption verifies that the version-two checksum
// binds the identity and outpoint key before startup or replay decisions.
func TestSweepOfferIdentityCorruption(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func([]byte) []byte
		key    func(wire.OutPoint) wire.OutPoint
	}{
		{
			name: "changed generation",
			mutate: func(value []byte) []byte {
				value[legacySweepOfferSize] ^= 1
				return value
			},
			key: func(op wire.OutPoint) wire.OutPoint { return op },
		},
		{
			name:   "swapped outpoint key",
			mutate: func(value []byte) []byte { return value },
			key: func(wire.OutPoint) wire.OutPoint {
				return outPoints[2]
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			db, store, kid := testKindergartenSweepOffer(t)
			blockHash := chainhash.Hash{5}
			require.NoError(t, store.RecordSweepOffer(
				&kid, blockHash,
			))
			target := test.key(kid.OutPoint())
			targetKey, err := sweepOfferOutpointKey(target)
			require.NoError(t, err)
			originalKey, err := sweepOfferOutpointKey(kid.OutPoint())
			require.NoError(t, err)
			require.NoError(t, kvdb.Update(db,
				func(tx kvdb.RwTx) error {
					chainBucket := tx.ReadWriteBucket(
						store.pfxChainKey,
					)
					bucket := chainBucket.NestedReadWriteBucket(
						sweepOfferIndexKey,
					)
					value := append([]byte(nil),
						bucket.Get(originalKey)...)
					return bucket.Put(targetKey,
						test.mutate(value))
				}, func() {}))
			_, err = store.FetchSweepOffer(target)
			require.Error(t, err)
			require.Error(t, store.CheckNoSweepOffers())
		})
	}
}

func TestNurserySweepOfferLateClass(t *testing.T) {
	_, store, kid := testKindergartenSweepOfferAt(t, 2300)
	require.NoError(t, store.RecordSweepOffer(
		&kid, chainhash.Hash{5},
	))
	marker, err := store.FetchSweepOffer(kid.OutPoint())
	require.NoError(t, err)
	require.Equal(t, uint32(2301), marker.ClassHeight)
	require.Equal(t, uint32(2125), marker.ConfHeight)
}

// TestNurserySweepOfferRejectsUncertainState checks that a marker is not
// written for a mismatched kid, duplicated index or crib-derived output.
func TestNurserySweepOfferRejectsUncertainState(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*testing.T, *channeldb.DB, *NurseryStore,
			*kidOutput)
	}{
		{"changed kid", func(_ *testing.T, _ *channeldb.DB,
			_ *NurseryStore, kid *kidOutput) {

			kid.SetConfHeight(2126)
		}},
		{"crib witness", func(_ *testing.T, _ *channeldb.DB,
			_ *NurseryStore, kid *kidOutput) {

			kid.witnessType = input.HtlcOfferedTimeoutSecondLevel
		}},
		{"duplicate channel", func(t *testing.T, db *channeldb.DB,
			store *NurseryStore, kid *kidOutput) {

			other := outPoints[2]
			key, err := prefixOutputKey(kndrPrefix, kid.OutPoint())
			require.NoError(t, err)
			var encoded bytes.Buffer
			require.NoError(t, kid.Encode(&encoded))
			require.NoError(t, kvdb.Update(db, func(tx kvdb.RwTx) error {
				bucket, err := store.createChannelBucket(tx, &other)
				if err != nil {
					return err
				}
				return bucket.Put(key, encoded.Bytes())
			}, func() {}))
		}},
		{"duplicate state", func(t *testing.T, db *channeldb.DB,
			store *NurseryStore, kid *kidOutput) {

			key, err := prefixOutputKey(psclPrefix, kid.OutPoint())
			require.NoError(t, err)
			var encoded bytes.Buffer
			require.NoError(t, kid.Encode(&encoded))
			require.NoError(t, kvdb.Update(db, func(tx kvdb.RwTx) error {
				bucket := store.getChannelBucketWrite(
					tx, kid.OriginChanPoint(),
				)
				return bucket.Put(key, encoded.Bytes())
			}, func() {}))
		}},
		{"duplicate height", func(t *testing.T, db *channeldb.DB,
			store *NurseryStore, kid *kidOutput) {

			key, err := prefixOutputKey(kndrPrefix, kid.OutPoint())
			require.NoError(t, err)
			require.NoError(t, kvdb.Update(db, func(tx kvdb.RwTx) error {
				bucket, err := store.createHeightChanBucket(
					tx, 2270, kid.OriginChanPoint(),
				)
				if err != nil {
					return err
				}
				return bucket.Put(key, []byte{})
			}, func() {}))
		}},
		{"height under another channel", func(t *testing.T,
			db *channeldb.DB, store *NurseryStore, kid *kidOutput) {

			key, err := prefixOutputKey(kndrPrefix, kid.OutPoint())
			require.NoError(t, err)
			other := outPoints[2]
			require.NoError(t, kvdb.Update(db, func(tx kvdb.RwTx) error {
				bucket, err := store.createHeightChanBucket(
					tx, 2270, &other,
				)
				if err != nil {
					return err
				}
				return bucket.Put(key, []byte{})
			}, func() {}))
		}},
		{"wrong height state", func(t *testing.T, db *channeldb.DB,
			store *NurseryStore, kid *kidOutput) {

			kinderKey, err := prefixOutputKey(
				kndrPrefix, kid.OutPoint(),
			)
			require.NoError(t, err)
			preschoolKey, err := prefixOutputKey(
				psclPrefix, kid.OutPoint(),
			)
			require.NoError(t, err)
			require.NoError(t, kvdb.Update(db, func(tx kvdb.RwTx) error {
				bucket := store.getHeightChanBucketWrite(
					tx, 2269, kid.OriginChanPoint(),
				)
				if err := bucket.Delete(kinderKey); err != nil {
					return err
				}
				return bucket.Put(preschoolKey, []byte{})
			}, func() {}))
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			db, store, kid := testKindergartenSweepOffer(t)
			test.mutate(t, db, store, &kid)
			require.Error(t, store.RecordSweepOffer(
				&kid, chainhash.Hash{5},
			))
			marker, err := store.FetchSweepOffer(kid.OutPoint())
			require.NoError(t, err)
			require.Nil(t, marker)
		})
	}
}

// TestNurserySweepOfferCorruptionFailsClosed verifies that an unknown record
// version cannot silently look like an absent marker.
func TestNurserySweepOfferCorruptionFailsClosed(t *testing.T) {
	db, store, kid := testKindergartenSweepOffer(t)
	require.NoError(t, store.RecordSweepOffer(
		&kid, chainhash.Hash{5},
	))
	key, err := sweepOfferOutpointKey(kid.OutPoint())
	require.NoError(t, err)
	require.NoError(t, kvdb.Update(db, func(tx kvdb.RwTx) error {
		chainBucket := tx.ReadWriteBucket(store.pfxChainKey)
		markerBucket := chainBucket.NestedReadWriteBucket(
			sweepOfferIndexKey,
		)
		value := append([]byte(nil), markerBucket.Get(key)...)
		value[0] = sweepOfferVersion + 1
		return markerBucket.Put(key, value)
	}, func() {}))
	_, err = store.FetchSweepOffer(kid.OutPoint())
	require.Error(t, err)
	require.Error(t, store.RecordSweepOffer(
		&kid, chainhash.Hash{5},
	))
	require.Error(t, store.CheckNoSweepOffers())
	require.NoError(t, kvdb.Update(db, func(tx kvdb.RwTx) error {
		chainBucket := tx.ReadWriteBucket(store.pfxChainKey)
		if err := chainBucket.DeleteNestedBucket(
			sweepOfferIndexKey,
		); err != nil {
			return err
		}
		return chainBucket.Put(sweepOfferIndexKey, []byte{})
	}, func() {}))
	require.Error(t, store.CheckNoSweepOffers())
	_, err = store.FetchSweepOffer(kid.OutPoint())
	require.Error(t, err)
}

// TestNurserySweepOfferBlocksBlindRebind leaves both indexes and the marker
// intact when a reorg arrives after the output may have reached Sweeper.
func TestNurserySweepOfferBlocksBlindRebind(t *testing.T) {
	db, store, kid := testKindergartenSweepOffer(t)
	blockHash := chainhash.Hash{5}
	require.NoError(t, store.RecordSweepOffer(&kid, blockHash))
	outpoint := kid.OutPoint()
	chanPoint := kid.OriginChanPoint()
	require.ErrorIs(t, store.RevertKinderToPreschool(
		chanPoint, &outpoint,
	), ErrSweepOfferUnresolved)
	require.ErrorIs(t, store.PreschoolToKinder(
		&kid, 0,
	), ErrSweepOfferUnresolved)
	parked := kid
	parked.SetConfHeight(0)
	require.ErrorIs(t, store.Incubate(
		[]kidOutput{parked}, nil,
	), ErrSweepOfferUnresolved)
	baby := babyOutputs[0]
	baby.kidOutput = kid
	require.ErrorIs(t, store.Incubate(
		nil, []babyOutput{baby},
	), ErrSweepOfferUnresolved)
	require.ErrorIs(t, store.CribToKinder(
		&baby,
	), ErrSweepOfferUnresolved)

	path := db.Path()
	require.NoError(t, db.Close())
	db = channeldb.OpenForTesting(t, path)
	store, err := NewNurseryStore(&chainHash, db)
	require.NoError(t, err)
	require.ErrorIs(t, store.RevertKinderToPreschool(
		chanPoint, &outpoint,
	), ErrSweepOfferUnresolved)
	kids, _, err := store.FetchClass(2269)
	require.NoError(t, err)
	require.Len(t, kids, 1)
	require.Equal(t, outpoint, kids[0].OutPoint())
	marker, err := store.FetchSweepOffer(outpoint)
	require.NoError(t, err)
	require.Equal(t, blockHash, marker.ConfBlock)
}

// TestNurseryPreschoolDuplicateAdmission accepts only a byte-identical replay
// while the output is still in preschool.
func TestNurseryPreschoolDuplicateAdmission(t *testing.T) {
	db := channeldb.OpenForTesting(t, t.TempDir())
	store, err := NewNurseryStore(&chainHash, db)
	require.NoError(t, err)
	kid := kidOutputs[0]
	kid.SetConfHeight(0)
	require.NoError(t, store.Incubate([]kidOutput{kid}, nil))
	require.NoError(t, store.Incubate([]kidOutput{kid}, nil))

	changed := kid
	changed.blocksToMaturity++
	require.ErrorContains(t, store.Incubate(
		[]kidOutput{changed}, nil,
	), "conflicting nursery output")
	otherChannel := kid
	otherChannel.originChanPoint = outPoints[2]
	require.ErrorContains(t, store.Incubate(
		[]kidOutput{otherChannel}, nil,
	), "conflicting nursery output")

	kid.SetConfHeight(2125)
	require.NoError(t, store.PreschoolToKinder(&kid, 0))
	kid.SetConfHeight(0)
	require.ErrorContains(t, store.Incubate(
		[]kidOutput{kid}, nil,
	), "conflicting nursery output")
}

// TestNurserySweepOfferRetainsGraduatedChannel keeps the channel record until
// a separately proven resolution can release an offered outpoint. A sweep
// result alone must not erase the nursery's last copy of that output.
func TestNurserySweepOfferRetainsGraduatedChannel(t *testing.T) {
	db, store, kid := testKindergartenSweepOffer(t)
	outpoint := kid.OutPoint()
	chanPoint := kid.OriginChanPoint()
	require.NoError(t, store.RecordSweepOffer(
		&kid, chainhash.Hash{5},
	))
	require.NoError(t, store.GraduateKinder(2269, &kid))

	assertRetained := func(store *NurseryStore) {
		t.Helper()
		mature, err := store.IsMatureChannel(chanPoint)
		require.NoError(t, err)
		require.False(t, mature)
		require.ErrorIs(t, store.RemoveChannel(
			chanPoint,
		), ErrSweepOfferUnresolved)
		var stateKeys [][]byte
		require.NoError(t, store.ForChanOutputs(chanPoint,
			func(key, _ []byte) error {
				stateKeys = append(stateKeys, append([]byte(nil), key...))
				return nil
			}, func() { stateKeys = nil },
		))
		gradKey, err := prefixOutputKey(gradPrefix, outpoint)
		require.NoError(t, err)
		require.Equal(t, [][]byte{gradKey}, stateKeys)
		marker, err := store.FetchSweepOffer(outpoint)
		require.NoError(t, err)
		require.NotNil(t, marker)
	}
	assertRetained(store)

	path := db.Path()
	require.NoError(t, db.Close())
	db = channeldb.OpenForTesting(t, path)
	store, err := NewNurseryStore(&chainHash, db)
	require.NoError(t, err)
	assertRetained(store)
}

// TestNurserySweepOfferForeignMarkerAndSwappedGrad checks the marker's key
// against the graduate key even if the marker value or graduate value is
// inconsistent with that channel.
func TestNurserySweepOfferForeignMarkerAndSwappedGrad(t *testing.T) {
	db, store, kid := testKindergartenSweepOffer(t)
	outpoint := kid.OutPoint()
	chanPoint := kid.OriginChanPoint()
	require.NoError(t, store.RecordSweepOffer(
		&kid, chainhash.Hash{5},
	))
	require.NoError(t, store.GraduateKinder(2269, &kid))
	markerKey, err := sweepOfferOutpointKey(outpoint)
	require.NoError(t, err)
	gradKey, err := prefixOutputKey(gradPrefix, outpoint)
	require.NoError(t, err)
	require.NoError(t, kvdb.Update(db, func(tx kvdb.RwTx) error {
		chainBucket := tx.ReadWriteBucket(store.pfxChainKey)
		markerBucket := chainBucket.NestedReadWriteBucket(
			sweepOfferIndexKey,
		)
		offer, err := decodeSweepOffer(
			outpoint, markerBucket.Get(markerKey),
		)
		if err != nil {
			return err
		}
		offer.ChanPoint = outPoints[2]
		value, err := encodeSweepOffer(offer)
		if err != nil {
			return err
		}
		return markerBucket.Put(markerKey, value)
	}, func() {}))
	mature, err := store.IsMatureChannel(chanPoint)
	require.NoError(t, err)
	require.False(t, mature)
	require.ErrorIs(t, store.RemoveChannel(
		chanPoint,
	), ErrSweepOfferUnresolved)

	swapped := kidOutputs[1]
	var swappedBytes bytes.Buffer
	require.NoError(t, swapped.Encode(&swappedBytes))
	require.NoError(t, kvdb.Update(db, func(tx kvdb.RwTx) error {
		bucket := store.getChannelBucketWrite(tx, chanPoint)
		return bucket.Put(gradKey, swappedBytes.Bytes())
	}, func() {}))
	mature, err = store.IsMatureChannel(chanPoint)
	require.NoError(t, err)
	require.False(t, mature)
	require.ErrorContains(t, store.RemoveChannel(
		chanPoint,
	), "mismatched identity")
}

// TestNurserySweepOfferOrphanBlocksRemoval keeps the channel when its marker
// still names that channel but the graduate row has been lost.
func TestNurserySweepOfferOrphanBlocksRemoval(t *testing.T) {
	db, store, kid := testKindergartenSweepOffer(t)
	outpoint := kid.OutPoint()
	chanPoint := kid.OriginChanPoint()
	require.NoError(t, store.RecordSweepOffer(
		&kid, chainhash.Hash{5},
	))
	require.NoError(t, store.GraduateKinder(2269, &kid))
	gradKey, err := prefixOutputKey(gradPrefix, outpoint)
	require.NoError(t, err)
	require.NoError(t, kvdb.Update(db, func(tx kvdb.RwTx) error {
		bucket := store.getChannelBucketWrite(tx, chanPoint)
		return bucket.Delete(gradKey)
	}, func() {}))
	mature, err := store.IsMatureChannel(chanPoint)
	require.NoError(t, err)
	require.False(t, mature)
	require.ErrorIs(t, store.RemoveChannel(
		chanPoint,
	), ErrSweepOfferUnresolved)
}

func TestNurseryStoreRejectsUnmigratedDB(t *testing.T) {
	db := channeldb.OpenForTesting(t, t.TempDir())
	path := db.Path()
	require.NoError(t, db.PutMeta(&channeldb.Meta{
		DbVersionNumber: channeldb.NurseryJournalVersion,
	}))
	require.NoError(t, db.Close())
	db = channeldb.OpenForTesting(
		t, path, channeldb.OptionNoMigration(true),
	)
	_, err := NewNurseryStore(&chainHash, db)
	require.ErrorContains(t, err, "requires DB version")
}
