package contractcourt

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/wire"
	"github.com/lightningnetwork/lnd/channeldb"
	"github.com/lightningnetwork/lnd/input"
	"github.com/lightningnetwork/lnd/kvdb"
	"github.com/lightningnetwork/lnd/sweep"
	"github.com/stretchr/testify/require"
)

func TestColdNurseryPublicationSnapshotReadOnlyBolt(t *testing.T) {
	db, store, kid := testKindergartenSweepOffer(t)
	marker, err := store.CreateSweepOffer(&kid, chainhash.Hash{5})
	require.NoError(t, err)
	path := filepath.Join(db.Path(), "channel.db")
	require.NoError(t, db.Close())
	info, err := os.Lstat(path)
	require.NoError(t, err)
	require.True(t, info.Mode().IsRegular())
	before, err := os.ReadFile(path)
	require.NoError(t, err)
	beforeHash := sha256.Sum256(before)

	backend, err := kvdb.GetBoltBackend(&kvdb.BoltBackendConfig{
		DBPath:     db.Path(),
		DBFileName: "channel.db",
		DBTimeout:  time.Second,
		ReadOnly:   true,
	})
	require.NoError(t, err)
	roDB, err := channeldb.CreateWithBackend(
		backend, channeldb.OptionNoMigration(true),
	)
	if err != nil {
		require.NoError(t, backend.Close())
		t.Fatal(err)
	}
	roClosed := false
	t.Cleanup(func() {
		if !roClosed {
			require.NoError(t, roDB.Close())
		}
	})
	roStore, err := NewNurseryStore(&chainHash, roDB)
	require.NoError(t, err)
	require.NoError(t, kvdb.View(roDB, func(tx kvdb.RTx) error {
		var meta channeldb.Meta
		if err := channeldb.FetchMeta(&meta, tx); err != nil {
			return err
		}
		require.Equal(t, channeldb.LatestDBVersion(),
			meta.DbVersionNumber)
		return channeldb.EnsureNoTombstone(tx)
	}, func() {}))
	snapshot, err := roStore.SnapshotColdPublication()
	require.NoError(t, err)
	require.Equal(t, []NurserySweepOffer{*marker}, snapshot.Offers)
	require.Len(t, snapshot.Prevouts, 1)
	require.Equal(t, marker.OutPoint, snapshot.Prevouts[0].OutPoint)
	require.Equal(t, int64(kid.Amount()), snapshot.Prevouts[0].KidAmount)
	require.Equal(t, kid.signDesc.Output.Value,
		snapshot.Prevouts[0].DescriptorOutput.Value)
	require.Equal(t, kid.signDesc.Output.PkScript,
		snapshot.Prevouts[0].DescriptorOutput.PkScript)
	require.Empty(t, snapshot.Intents)
	require.ErrorIs(t, roStore.CheckNoSweepOffers(), ErrSweepOfferUnresolved)
	require.NoError(t, roDB.Close())
	roClosed = true

	after, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, beforeHash, sha256.Sum256(after))
}

func TestColdNurseryPublicationSnapshot(t *testing.T) {
	t.Run("empty and unjournaled marker stay unresolved", func(t *testing.T) {
		_, store, kid := testKindergartenSweepOffer(t)
		snapshot, err := store.SnapshotColdPublication()
		require.NoError(t, err)
		require.Empty(t, snapshot.Offers)
		require.Empty(t, snapshot.Intents)
		marker, err := store.CreateSweepOffer(&kid, chainhash.Hash{5})
		require.NoError(t, err)
		snapshot, err = store.SnapshotColdPublication()
		require.NoError(t, err)
		require.Equal(t, []NurserySweepOffer{*marker}, snapshot.Offers)
		require.Len(t, snapshot.Prevouts, 1)
		require.Equal(t, kid.OutPoint(), snapshot.Prevouts[0].OutPoint)
		snapshot.Prevouts[0].DescriptorOutput.PkScript[0] ^= 1
		fresh, err := store.SnapshotColdPublication()
		require.NoError(t, err)
		require.Equal(t, kid.signDesc.Output.PkScript,
			fresh.Prevouts[0].DescriptorOutput.PkScript)
		require.Empty(t, snapshot.Intents)
		require.ErrorIs(t, store.CheckNoSweepOffers(),
			ErrSweepOfferUnresolved)
	})
	t.Run("changed kid or class index fails closed", func(t *testing.T) {
		for _, corruption := range []string{
			"kid", "missing class", "nonempty class",
		} {
			db, store, kid := testKindergartenSweepOffer(t)
			marker, err := store.CreateSweepOffer(
				&kid, chainhash.Hash{5})
			require.NoError(t, err)
			key, err := prefixOutputKey(kndrPrefix, kid.OutPoint())
			require.NoError(t, err)
			require.NoError(t, kvdb.Update(db,
				func(tx kvdb.RwTx) error {
					if corruption == "kid" {
						bucket := store.getChannelBucketWrite(
							tx, &marker.ChanPoint)
						changed := bytes.Clone(bucket.Get(key))
						changed[0] ^= 1
						return bucket.Put(key, changed)
					}
					bucket := store.getHeightChanBucketWrite(
						tx, marker.ClassHeight,
						&marker.ChanPoint)
					if corruption == "missing class" {
						return bucket.Delete(key)
					}
					return bucket.Put(key, []byte{1})
				}, func() {}))
			snapshot, err := store.SnapshotColdPublication()
			require.Nil(t, snapshot)
			require.ErrorIs(t, err, ErrSweepOfferUnresolved)
		}
	})
	t.Run("conflicting nursery indexes fail closed", func(t *testing.T) {
		for _, conflict := range []string{
			"another state", "another maturity",
		} {
			t.Run(conflict, func(t *testing.T) {
				db, store, kid := testKindergartenSweepOffer(t)
				marker, err := store.CreateSweepOffer(
					&kid, chainhash.Hash{5},
				)
				require.NoError(t, err)
				require.NoError(t, kvdb.Update(db,
					func(tx kvdb.RwTx) error {
						if conflict == "another state" {
							key, err := prefixOutputKey(
								psclPrefix, kid.OutPoint(),
							)
							if err != nil {
								return err
							}
							bucket := store.getChannelBucketWrite(
								tx, &marker.ChanPoint,
							)
							return bucket.Put(key, []byte{1})
						}
						key, err := prefixOutputKey(
							kndrPrefix, kid.OutPoint(),
						)
						if err != nil {
							return err
						}
						bucket, err := store.createHeightChanBucket(
							tx, marker.ClassHeight+1,
							&marker.ChanPoint,
						)
						if err != nil {
							return err
						}
						return bucket.Put(key, []byte{})
					}, func() {}))
				snapshot, err := store.SnapshotColdPublication()
				require.Nil(t, snapshot)
				require.ErrorIs(t, err, ErrSweepOfferUnresolved)
			})
		}
	})
	t.Run("linked variants survive together", func(t *testing.T) {
		_, store, _, admission, tx := testAcceptedNurseryOffer(t)
		require.NoError(t, store.RecordMarkerLinkedPublishIntent(
			tx, []sweep.NurseryAdmission{admission},
		))
		replacement := tx.Copy()
		replacement.LockTime = 1
		require.NoError(t, store.RecordMarkerLinkedPublishIntent(
			replacement, []sweep.NurseryAdmission{admission},
		))
		snapshot, err := store.SnapshotColdPublication()
		require.NoError(t, err)
		require.Len(t, snapshot.Offers, 1)
		require.Len(t, snapshot.Intents, 2)
		ids := map[chainhash.Hash]struct{}{}
		for _, intent := range snapshot.Intents {
			require.False(t, intent.UnknownProvenance)
			require.Equal(t, []sweep.NurseryAdmission{admission},
				intent.Record.NurseryAdmissions)
			require.Equal(t, intent.TxID, intent.Record.Tx.TxHash())
			ids[intent.TxID] = struct{}{}
		}
		require.Contains(t, ids, tx.TxHash())
		require.Contains(t, ids, replacement.TxHash())
	})
	t.Run("version one stays unknown", func(t *testing.T) {
		db, store, _, _, tx := testAcceptedNurseryOffer(t)
		require.NoError(t, kvdb.Update(db, func(dbtx kvdb.RwTx) error {
			return sweep.RecordPublishIntentInTx(dbtx, tx)
		}, func() {}))
		snapshot, err := store.SnapshotColdPublication()
		require.NoError(t, err)
		require.Len(t, snapshot.Offers, 1)
		require.Len(t, snapshot.Intents, 1)
		require.True(t, snapshot.Intents[0].UnknownProvenance)
		require.Empty(t, snapshot.Intents[0].Record.NurseryAdmissions)
		require.Equal(t, tx.TxHash(), snapshot.Intents[0].TxID)
	})
	t.Run("orphan and mismatched link fail closed", func(t *testing.T) {
		for _, orphan := range []bool{false, true} {
			db, store, _, admission, tx := testAcceptedNurseryOffer(t)
			if orphan {
				admission.OutPoint = wire.OutPoint{
					Hash: chainhash.Hash{8}, Index: 1,
				}
				tx.TxIn[0].PreviousOutPoint = admission.OutPoint
			} else {
				admission.Token = chainhash.Hash{9}
			}
			require.NoError(t, kvdb.Update(db,
				func(dbtx kvdb.RwTx) error {
					return sweep.RecordLinkedPublishIntentInTx(
						dbtx, tx,
						[]sweep.NurseryAdmission{admission},
					)
				}, func() {}))
			snapshot, err := store.SnapshotColdPublication()
			require.ErrorIs(t, err, ErrSweepOfferUnresolved)
			require.Nil(t, snapshot)
		}
	})
	t.Run("incomplete marked batch fails closed", func(t *testing.T) {
		db, store, first, admission, tx := testAcceptedNurseryOffer(t)
		second := kidOutputs[1]
		second.witnessType = input.HtlcAcceptedSuccessSecondLevel
		second.isHtlc = true
		second.blocksToMaturity = 144
		second.SetConfHeight(0)
		require.NoError(t, store.Incubate([]kidOutput{second}, nil))
		second.SetConfHeight(2125)
		require.NoError(t, store.PreschoolToKinder(&second, 0))
		_, err := store.CreateSweepOffer(&second, chainhash.Hash{5})
		require.NoError(t, err)
		require.NotEqual(t, first.OutPoint(), second.OutPoint())
		tx.AddTxIn(&wire.TxIn{PreviousOutPoint: second.OutPoint()})
		require.NoError(t, kvdb.Update(db,
			func(dbtx kvdb.RwTx) error {
				return sweep.RecordLinkedPublishIntentInTx(
					dbtx, tx,
					[]sweep.NurseryAdmission{admission},
				)
			}, func() {}))
		snapshot, err := store.SnapshotColdPublication()
		require.ErrorIs(t, err, ErrSweepOfferUnresolved)
		require.Nil(t, snapshot)
	})
	t.Run("record limit returns no partial snapshot", func(t *testing.T) {
		db, store, _ := testKindergartenSweepOffer(t)
		require.NoError(t, kvdb.Update(db, func(dbtx kvdb.RwTx) error {
			for i := 0; i <= coldNurserySnapshotMaxRecords; i++ {
				var hash chainhash.Hash
				binary.BigEndian.PutUint32(hash[:4], uint32(i+1))
				tx := outboundTestTx(wire.OutPoint{Hash: hash})
				if err := sweep.RecordPublishIntentInTx(
					dbtx, tx,
				); err != nil {
					return err
				}
			}
			return nil
		}, func() {}))
		snapshot, err := store.SnapshotColdPublication()
		require.ErrorIs(t, err, ErrSweepOfferUnresolved)
		require.Nil(t, snapshot)
	})
}
