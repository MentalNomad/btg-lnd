package channeldb

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	graphdb "github.com/lightningnetwork/lnd/graph/db"
	"github.com/lightningnetwork/lnd/kvdb"
	"github.com/lightningnetwork/lnd/lnwire"
	"github.com/stretchr/testify/require"
)

// btgClosedBoltDigest reads only a test-owned, closed Bolt file. The digest
// models an expected state held outside the older snapshot; it is not a
// production rollback detector.
func btgClosedBoltDigest(t *testing.T, path string) [32]byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(path, dbName))
	require.NoError(t, err)
	return sha256.Sum256(data)
}

// TestBTGStaleWholeBoltSnapshotRequiresExternalAnchor uses only synthetic
// shell state and sequential closed DB handles. It demonstrates that a copied
// earlier Bolt file can still be opened after a later DLP update exists in a
// different file. It never connects the stale state to a peer.
func TestBTGStaleWholeBoltSnapshotRequiresExternalAnchor(t *testing.T) {
	working := t.TempDir()
	stale := t.TempDir()
	db, _ := openBTGAtomicityDB(t, working)
	t.Cleanup(func() {
		if db != nil {
			_ = db.Close()
		}
	})
	shell, err := genRandomChannelShell()
	require.NoError(t, err)
	shell.Chan.chanStatus = ChanStatusDefault
	point := shell.Chan.FundingOutpoint
	peer := shell.Chan.IdentityPub
	require.NoError(t, db.ChannelStateDB().RestoreChannelShells(shell))
	require.NoError(t, db.Close())
	db = nil

	// Snapshot A is made only from a closed test-owned Bolt file. The two
	// files are never opened together and are never used as live identities.
	oldBytes, err := os.ReadFile(filepath.Join(working, dbName))
	require.NoError(t, err)
	copyFile := filepath.Join(stale, dbName)
	require.NoError(t, os.WriteFile(copyFile, oldBytes, 0o600))
	oldDigest := sha256.Sum256(oldBytes)
	require.Equal(t, oldDigest, btgClosedBoltDigest(t, stale))

	db, _ = openBTGAtomicityDB(t, working)
	channel, err := db.ChannelStateDB().FetchChannel(point)
	require.NoError(t, err)
	privatePoint, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	commitPoint := privatePoint.PubKey()
	require.NoError(t, channel.MarkDataLoss(commitPoint))
	require.NoError(t, db.Close())
	db = nil
	newDigest := btgClosedBoltDigest(t, working)
	require.NotEqual(t, oldDigest, newDigest)

	// State B was durable before opening the older A snapshot. Its digest is
	// kept only in parent test memory, outside the copied file.
	db, _ = openBTGAtomicityDB(t, working)
	channel, err = db.ChannelStateDB().FetchChannel(point)
	require.NoError(t, err)
	require.True(t, channel.HasChanStatus(ChanStatusRestored))
	require.True(t, channel.HasChanStatus(ChanStatusLocalDataLoss))
	storedPoint, err := channel.DataLossCommitPoint()
	require.NoError(t, err)
	require.True(t, storedPoint.IsEqual(commitPoint))
	require.NoError(t, db.Close())
	db = nil

	require.Equal(t, oldDigest, btgClosedBoltDigest(t, stale))
	require.NotEqual(t, newDigest, btgClosedBoltDigest(t, stale))
	db, _ = openBTGAtomicityDB(t, stale)
	channel, err = db.ChannelStateDB().FetchChannel(point)
	require.NoError(t, err)
	require.True(t, channel.HasChanStatus(ChanStatusRestored))
	require.False(t, channel.HasChanStatus(ChanStatusLocalDataLoss))
	_, err = channel.DataLossCommitPoint()
	require.ErrorIs(t, err, ErrNoCommitPoint)
	_, err = db.ChannelStateDB().linkNodeDB.FetchLinkNode(peer)
	require.NoError(t, err)
	var outpoint bytes.Buffer
	require.NoError(t, graphdb.WriteOutpoint(&outpoint, &point))
	chanID := lnwire.NewChanIDFromOutPoint(point)
	require.NoError(t, kvdb.View(db.Backend, func(tx kvdb.RTx) error {
		outpoints := tx.ReadBucket(outpointBucket)
		chanIDs := tx.ReadBucket(chanIDBucket)
		require.NotNil(t, outpoints)
		require.NotNil(t, chanIDs)
		require.NotNil(t, outpoints.Get(outpoint.Bytes()))
		require.NotNil(t, chanIDs.Get(chanID[:]))
		return nil
	}, func() {}))
	live, err := db.ChannelStateDB().FetchAllOpenChannels()
	if !errors.Is(err, ErrNoActiveChannels) {
		require.NoError(t, err)
	}
	require.Empty(t, live)

	// Re-importing the identical shell is idempotent, but it cannot recreate
	// a DLP point that is absent from both the SCB shell and stale DB.
	require.NoError(t, db.ChannelStateDB().RestoreChannelShells(shell))
	channel, err = db.ChannelStateDB().FetchChannel(point)
	require.NoError(t, err)
	require.False(t, channel.HasChanStatus(ChanStatusLocalDataLoss))
	_, err = channel.DataLossCommitPoint()
	require.ErrorIs(t, err, ErrNoCommitPoint)
	require.NoError(t, db.Close())
	db = nil
}
