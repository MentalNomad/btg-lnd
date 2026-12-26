package coldinspect

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/wire"
	"github.com/btcsuite/btcwallet/walletdb"
	"github.com/btcsuite/btcwallet/wtxmgr"
	"github.com/lightningnetwork/lnd/channeldb"
	"github.com/lightningnetwork/lnd/contractcourt"
	"github.com/lightningnetwork/lnd/kvdb"
	"github.com/lightningnetwork/lnd/sweep"
	"github.com/stretchr/testify/require"
)

func coldTestTx(previous wire.OutPoint) *wire.MsgTx {
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{
		PreviousOutPoint: previous,
		Witness:          wire.TxWitness{{1, 2, 3}},
	})
	tx.AddTxOut(&wire.TxOut{Value: 10, PkScript: []byte{0x51}})
	return tx
}

func TestJoinSnapshotsPreservesUncertainty(t *testing.T) {
	marked := wire.OutPoint{Hash: chainhash.Hash{1}, Index: 2}
	tx := coldTestTx(marked)
	txID := tx.TxHash()
	channel := &contractcourt.ColdNurseryPublicationSnapshot{
		Offers: []contractcourt.NurserySweepOffer{{OutPoint: marked}},
		Intents: []contractcourt.ColdPublishIntent{{
			TxID: txID,
			Record: sweep.PublishIntentRecord{
				Tx: tx.Copy(),
			},
			UnknownProvenance: true,
		}},
	}
	walletTxs := []wtxmgr.UnminedSnapshot{{TxID: txID, Tx: tx.Copy()}}
	evidence, err := joinSnapshots(channel, walletTxs)
	require.NoError(t, err)
	require.Len(t, evidence.Relations, 1)
	require.Equal(t, txID, evidence.Relations[0].TxID)
	require.Equal(t, []wire.OutPoint{marked},
		evidence.Relations[0].MarkedInputs)
	require.True(t, evidence.Relations[0].JournalPresent)
	require.True(t, evidence.Channel.Intents[0].UnknownProvenance)
	require.Empty(t, evidence.JournalOnly)

	// TxHash excludes witnesses, so these different signed bytes still
	// have the same txid and must never be treated as an exact match.
	changed := tx.Copy()
	changed.TxIn[0].Witness = wire.TxWitness{{4, 5, 6}}
	require.Equal(t, txID, changed.TxHash())
	conflict, err := joinSnapshots(channel,
		[]wtxmgr.UnminedSnapshot{{TxID: txID, Tx: changed}})
	require.Nil(t, conflict)
	require.ErrorIs(t, err, ErrEvidenceConflict)

	// Absence from this wallet's unmined store leaves the journaled
	// transaction in the evidence. A different wallet tx spending the
	// marker remains unattributed, not silently classified as safe.
	other := tx.Copy()
	other.LockTime = 1
	otherID := other.TxHash()
	evidence, err = joinSnapshots(channel,
		[]wtxmgr.UnminedSnapshot{{TxID: otherID, Tx: other}})
	require.NoError(t, err)
	require.Equal(t, []chainhash.Hash{txID}, evidence.JournalOnly)
	require.Equal(t, []wire.OutPoint{marked},
		evidence.Relations[0].MarkedInputs)
	require.False(t, evidence.Relations[0].JournalPresent)

	// Malformed or duplicated caller-supplied records fail without a
	// partially classified result.
	for _, entries := range [][]wtxmgr.UnminedSnapshot{
		{{TxID: txID, Tx: nil}},
		{{TxID: otherID, Tx: tx}},
		{{TxID: txID, Tx: tx}, {TxID: txID, Tx: tx}},
	} {
		evidence, err := joinSnapshots(channel, entries)
		require.Nil(t, evidence)
		require.ErrorIs(t, err, ErrEvidenceConflict)
	}
}

func TestSnapshotStoppedBoltFiles(t *testing.T) {
	params := &chaincfg.TestNet3Params
	channelDir := t.TempDir()
	channelDB := channeldb.OpenForTesting(t, channelDir)
	tx := coldTestTx(wire.OutPoint{Hash: chainhash.Hash{3}})
	err := kvdb.Update(channelDB, func(dbtx kvdb.RwTx) error {
		return sweep.RecordPublishIntentInTx(dbtx, tx)
	}, func() {})
	require.NoError(t, err)
	require.NoError(t, channelDB.Close())
	channelPath := filepath.Join(channelDir, "channel.db")

	walletPath := filepath.Join(t.TempDir(), "wallet.db")
	walletDB, err := walletdb.Create(
		"bdb", walletPath, false, time.Second, false,
	)
	require.NoError(t, err)
	rec, err := wtxmgr.NewTxRecordFromMsgTx(tx, time.Unix(123, 0))
	require.NoError(t, err)
	err = walletdb.Update(walletDB, func(dbtx walletdb.ReadWriteTx) error {
		ns, err := dbtx.CreateTopLevelBucket([]byte("wtxmgr"))
		if err != nil {
			return err
		}
		if err := wtxmgr.Create(ns); err != nil {
			return err
		}
		store, err := wtxmgr.Open(ns, params)
		if err != nil {
			return err
		}
		return store.InsertTx(ns, rec, nil)
	})
	require.NoError(t, err)
	require.NoError(t, walletDB.Close())
	_, beforeChannel, err := inspectFile(channelPath)
	require.NoError(t, err)
	_, beforeWallet, err := inspectFile(walletPath)
	require.NoError(t, err)

	evidence, err := SnapshotStoppedBoltFiles(
		channelPath, walletPath, params.GenesisHash, params,
	)
	require.NoError(t, err)
	require.Len(t, evidence.Channel.Intents, 1)
	require.True(t, evidence.Channel.Intents[0].UnknownProvenance)
	require.Len(t, evidence.Wallet, 1)
	require.Len(t, evidence.Relations, 1)
	require.True(t, evidence.Relations[0].JournalPresent)
	require.Empty(t, evidence.JournalOnly)
	_, afterChannel, err := inspectFile(channelPath)
	require.NoError(t, err)
	_, afterWallet, err := inspectFile(walletPath)
	require.NoError(t, err)
	require.Equal(t, beforeChannel, afterChannel)
	require.Equal(t, beforeWallet, afterWallet)

	missing := filepath.Join(t.TempDir(), "missing.db")
	noEvidence, err := SnapshotStoppedBoltFiles(
		missing, walletPath, params.GenesisHash, params,
	)
	require.Nil(t, noEvidence)
	require.Error(t, err)
	_, err = os.Lstat(missing)
	require.True(t, errors.Is(err, os.ErrNotExist))
	noEvidence, err = SnapshotStoppedBoltFiles(
		channelPath, channelPath, params.GenesisHash, params,
	)
	require.Nil(t, noEvidence)
	require.ErrorIs(t, err, ErrEvidenceConflict)
	noEvidence, err = SnapshotStoppedBoltFiles(
		channelPath, walletPath, params.GenesisHash,
		&chaincfg.RegressionNetParams,
	)
	require.Nil(t, noEvidence)
	require.ErrorIs(t, err, ErrEvidenceConflict)

	// NoMigration must not let an unsupported channel schema or a
	// migration tombstone be interpreted as current cold evidence.
	openForMutation := func() *channeldb.DB {
		backend, err := kvdb.Open(
			kvdb.BoltBackendName, channelPath, false, time.Second,
			false,
		)
		require.NoError(t, err)
		db, err := channeldb.CreateWithBackend(
			backend, channeldb.OptionNoMigration(true),
		)
		require.NoError(t, err)
		return db
	}
	db := openForMutation()
	require.NoError(t, db.PutMeta(&channeldb.Meta{
		DbVersionNumber: channeldb.LatestDBVersion() + 1,
	}))
	require.NoError(t, db.Close())
	noEvidence, err = SnapshotStoppedBoltFiles(
		channelPath, walletPath, params.GenesisHash, params,
	)
	require.Nil(t, noEvidence)
	require.ErrorIs(t, err, ErrEvidenceConflict)

	db = openForMutation()
	require.NoError(t, db.PutMeta(&channeldb.Meta{
		DbVersionNumber: channeldb.LatestDBVersion(),
	}))
	require.NoError(t, kvdb.Update(db, func(tx kvdb.RwTx) error {
		return channeldb.AddMarker(
			tx, channeldb.TombstoneKey, []byte("migrated"),
		)
	}, func() {}))
	require.NoError(t, db.Close())
	noEvidence, err = SnapshotStoppedBoltFiles(
		channelPath, walletPath, params.GenesisHash, params,
	)
	require.Nil(t, noEvidence)
	require.Error(t, err)
}
