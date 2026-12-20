package contractcourt

import (
	"errors"
	"testing"
	"time"

	"github.com/btcsuite/btcd/wire"
	"github.com/lightningnetwork/lnd/chainio"
	"github.com/lightningnetwork/lnd/chainntnfs"
	"github.com/lightningnetwork/lnd/channeldb"
	"github.com/lightningnetwork/lnd/input"
	"github.com/lightningnetwork/lnd/kvdb"
	"github.com/lightningnetwork/lnd/lnwallet/chainfee"
	"github.com/lightningnetwork/lnd/sweep"
	"github.com/stretchr/testify/require"
)

func dueTaggedNursery(t *testing.T) (*channeldb.DB, *NurseryStore,
	*nurseryCanonicalChain, kidOutput) {

	t.Helper()
	chain, offer := canonicalOfferFixture(t)
	db := channeldb.OpenForTesting(t, t.TempDir())
	store, err := NewNurseryStore(&chain.genesis, db)
	require.NoError(t, err)
	kid := offer.kid
	kid.SetConfHeight(0)
	require.NoError(t, store.Incubate([]kidOutput{kid}, nil))
	kid.SetConfHeight(2125)
	require.NoError(t, store.PreschoolToKinder(&kid, 0))
	return db, store, chain, kid
}

// TestDueTaggedNurseryHandoff exercises the due-class route through the
// actual nursery store and Sweeper collector. The server never enables this
// path yet; no publisher, wallet, or Core is used by this test.
func TestDueTaggedNurseryHandoff(t *testing.T) {
	db, store, chain, kid := dueTaggedNursery(t)
	sweeper := sweep.New(&sweep.UtxoSweeperConfig{
		Notifier:             sweep.NewMockNotifier(t),
		FeeEstimator:         chainfee.NewStaticEstimator(12500, 0),
		NoDeadlineConfTarget: 6,
		OnNurseryAdmission:   store.AcknowledgeSweeperAdmission,
	})
	require.NoError(t, sweeper.Start(chainio.NewBeat(
		chainntnfs.BlockEpoch{Height: 2269},
	)))
	defer func() { require.NoError(t, sweeper.Stop()) }()
	nursery := NewUtxoNursery(&NurseryConfig{
		ChainIO: chain, Store: store, SweepInput: sweeper.SweepInput,
		Budget:                   DefaultBudgetConfig(),
		enableTaggedSweepHandoff: true,
		LatchTaggedOutbound:      store.LatchTaggedOutbound,
	})
	require.NoError(t, nursery.graduateClass(2269))
	snapshot, err := store.SnapshotColdPublication()
	require.NoError(t, err)
	require.Len(t, snapshot.Offers, 1)
	require.Empty(t, snapshot.Intents)
	marker := snapshot.Offers[0]
	require.Equal(t, kid.OutPoint(), marker.OutPoint)
	require.Equal(t, chain.block.BlockHash(), marker.ConfBlock)
	admission := sweep.NurseryAdmission{
		OutPoint: marker.OutPoint, Generation: marker.Generation,
		Token: marker.AdmissionToken,
	}
	tx := outboundTestTx(kid.OutPoint())
	require.NoError(t, store.RecordMarkerLinkedPublishIntent(
		tx, []sweep.NurseryAdmission{admission},
	))
	require.NoError(t, nursery.Stop())
	require.NoError(t, db.Close())

	backend, err := kvdb.GetBoltBackend(&kvdb.BoltBackendConfig{
		DBPath: db.Path(), DBFileName: "channel.db",
		DBTimeout: time.Second, ReadOnly: true,
	})
	require.NoError(t, err)
	roDB, err := channeldb.CreateWithBackend(
		backend, channeldb.OptionNoMigration(true),
	)
	require.NoError(t, err)
	roStore, err := NewNurseryStore(&chain.genesis, roDB)
	require.NoError(t, err)
	stopped, err := roStore.SnapshotColdPublication()
	require.NoError(t, err)
	require.Len(t, stopped.Offers, 1)
	require.Len(t, stopped.Prevouts, 1)
	require.Len(t, stopped.Intents, 1)
	require.Equal(t, marker, stopped.Offers[0])
	require.Equal(t, tx.TxHash(), stopped.Intents[0].TxID)
	require.Equal(t, []sweep.NurseryAdmission{admission},
		stopped.Intents[0].Record.NurseryAdmissions)
	require.NoError(t, roDB.Close())
}

func TestDueTaggedNurseryHandoffFailureRetainsMarker(t *testing.T) {
	_, store, chain, kid := dueTaggedNursery(t)
	called := 0
	nursery := NewUtxoNursery(&NurseryConfig{
		ChainIO: chain, Store: store,
		SweepInput: func(_ input.Input, params sweep.Params) (
			chan sweep.Result, error) {
			called++
			require.True(t, params.NurseryGeneration.IsSome())
			require.True(t, params.AdmissionToken.IsSome())
			return nil, errors.New("collector unavailable")
		},
		Budget:                   DefaultBudgetConfig(),
		enableTaggedSweepHandoff: true,
		LatchTaggedOutbound:      store.LatchTaggedOutbound,
	})
	require.Error(t, nursery.graduateClass(2269))
	require.Equal(t, 1, called)
	marker, err := store.FetchSweepOffer(kid.OutPoint())
	require.NoError(t, err)
	require.NotNil(t, marker)
	admission := sweep.NurseryAdmission{
		OutPoint: marker.OutPoint, Generation: marker.Generation,
		Token: marker.AdmissionToken,
	}
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: kid.OutPoint()})
	tx.AddTxOut(&wire.TxOut{Value: 1, PkScript: []byte{0x51}})
	require.ErrorIs(t, store.RecordMarkerLinkedPublishIntent(
		tx, []sweep.NurseryAdmission{admission},
	), ErrSweepOfferUnresolved)
	require.Error(t, nursery.graduateClass(2269))
	require.Equal(t, 1, called)
	require.NoError(t, nursery.Stop())
}

func TestDueTaggedNurseryHandoffMissingBackend(t *testing.T) {
	for _, missing := range []string{"chain", "sweeper"} {
		t.Run(missing, func(t *testing.T) {
			_, store, chain, kid := dueTaggedNursery(t)
			cfg := &NurseryConfig{
				ChainIO: chain,
				Store:   store,
				SweepInput: func(input.Input, sweep.Params) (
					chan sweep.Result, error) {
					t.Fatal("unexpected Sweeper offer")
					return nil, nil
				},
				Budget:                   DefaultBudgetConfig(),
				enableTaggedSweepHandoff: true,
				LatchTaggedOutbound:      store.LatchTaggedOutbound,
			}
			if missing == "chain" {
				cfg.ChainIO = nil
			} else {
				cfg.SweepInput = nil
			}
			nursery := NewUtxoNursery(cfg)
			require.ErrorIs(t, nursery.graduateClass(2269),
				ErrSweepOfferUnresolved)
			marker, err := store.FetchSweepOffer(kid.OutPoint())
			require.NoError(t, err)
			require.Nil(t, marker)
			require.ErrorIs(t, nursery.graduateClass(2269),
				ErrSweepOfferUnresolved)
			require.NoError(t, nursery.Stop())
		})
	}
}
