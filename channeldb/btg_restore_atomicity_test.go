package channeldb

import (
	"bytes"
	"errors"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	graphdb "github.com/lightningnetwork/lnd/graph/db"
	"github.com/lightningnetwork/lnd/kvdb"
	"github.com/lightningnetwork/lnd/lnwire"
	"github.com/stretchr/testify/require"
)

var errBTGPrecommitAbort = errors.New("synthetic precommit abort")
var errBTGCommittedReport = errors.New("synthetic error after durable commit")

// btgAbortBackend reports one synthetic error either before or after Bolt
// commits an update. No production backend behavior is changed.
type btgAbortBackend struct {
	kvdb.Backend
	abortNext           bool
	reportCommittedNext bool
}

func (b *btgAbortBackend) Update(f func(kvdb.RwTx) error,
	reset func()) error {

	if b.reportCommittedNext {
		b.reportCommittedNext = false
		if err := b.Backend.Update(f, reset); err != nil {
			return err
		}
		return errBTGCommittedReport
	}
	if !b.abortNext {
		return b.Backend.Update(f, reset)
	}
	b.abortNext = false
	return b.Backend.Update(func(tx kvdb.RwTx) error {
		if err := f(tx); err != nil {
			return err
		}
		return errBTGPrecommitAbort
	}, reset)
}

// TestBTGRestoreAndDLPAmbiguousCommit models a caller receiving an error after
// Bolt has committed the update. A new DB handle must recognize the persisted
// shell/DLP state, and repeating the same SCB shell must not overwrite it.
// This is not a process-kill, power-loss or whole-DB rollback test.
func TestBTGRestoreAndDLPAmbiguousCommit(t *testing.T) {
	path := t.TempDir()
	db, backend := openBTGAtomicityDB(t, path)
	t.Cleanup(func() {
		if db != nil {
			_ = db.Close()
		}
	})
	shell, err := genRandomChannelShell()
	require.NoError(t, err)
	originalShell := *shell
	originalChannel := *shell.Chan
	originalChannel.chanStatus = ChanStatusDefault
	freshShell := func() *ChannelShell {
		copyShell := originalShell
		copyChannel := originalChannel
		copyShell.Chan = &copyChannel
		return &copyShell
	}
	point := originalChannel.FundingOutpoint
	peer := originalChannel.IdentityPub

	backend.reportCommittedNext = true
	require.ErrorIs(t, db.ChannelStateDB().RestoreChannelShells(freshShell()),
		errBTGCommittedReport)
	require.NoError(t, db.Close())
	db, backend = openBTGAtomicityDB(t, path)

	channel, err := db.ChannelStateDB().FetchChannel(point)
	require.NoError(t, err)
	require.True(t, channel.HasChanStatus(ChanStatusRestored))
	require.Equal(t, originalChannel.Capacity, channel.Capacity)
	live, err := db.ChannelStateDB().FetchAllOpenChannels()
	require.NoError(t, err)
	require.Empty(t, live)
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

	require.NoError(t, db.ChannelStateDB().RestoreChannelShells(freshShell()))
	conflict := freshShell()
	conflict.Chan.Capacity++
	require.ErrorIs(t, db.ChannelStateDB().RestoreChannelShells(conflict),
		ErrRestoredShellConflict)

	privatePoint, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	commitPoint := privatePoint.PubKey()
	backend.reportCommittedNext = true
	require.ErrorIs(t, channel.MarkDataLoss(commitPoint),
		errBTGCommittedReport)
	require.NoError(t, db.Close())
	db, _ = openBTGAtomicityDB(t, path)
	channel, err = db.ChannelStateDB().FetchChannel(point)
	require.NoError(t, err)
	require.True(t, channel.HasChanStatus(ChanStatusRestored))
	require.True(t, channel.HasChanStatus(ChanStatusLocalDataLoss))
	storedPoint, err := channel.DataLossCommitPoint()
	require.NoError(t, err)
	require.True(t, storedPoint.IsEqual(commitPoint))
	require.Equal(t, originalChannel.Capacity, channel.Capacity)

	require.NoError(t, db.ChannelStateDB().RestoreChannelShells(freshShell()))
	require.NoError(t, channel.MarkDataLoss(commitPoint))
	require.NoError(t, db.Close())
	db, _ = openBTGAtomicityDB(t, path)
	channel, err = db.ChannelStateDB().FetchChannel(point)
	require.NoError(t, err)
	require.True(t, channel.HasChanStatus(ChanStatusRestored))
	require.True(t, channel.HasChanStatus(ChanStatusLocalDataLoss))
	storedPoint, err = channel.DataLossCommitPoint()
	require.NoError(t, err)
	require.True(t, storedPoint.IsEqual(commitPoint))
	live, err = db.ChannelStateDB().FetchAllOpenChannels()
	require.NoError(t, err)
	require.Empty(t, live)
	require.NoError(t, db.Close())
	db = nil
}

func openBTGAtomicityDB(t *testing.T, path string) (*DB, *btgAbortBackend) {
	t.Helper()
	backend, err := kvdb.GetBoltBackend(&kvdb.BoltBackendConfig{
		DBPath: path, DBFileName: dbName,
		DBTimeout: kvdb.DefaultDBTimeout,
	})
	require.NoError(t, err)
	wrapped := &btgAbortBackend{Backend: backend}
	db, err := CreateWithBackend(wrapped)
	if err != nil {
		_ = backend.Close()
	}
	require.NoError(t, err)
	return db, wrapped
}

// TestBTGRestoreAndDLPPrecommitAbort checks durable transaction boundaries on
// a disposable Bolt DB. It does not model a process crash or stale whole-DB
// reuse against a live peer.
func TestBTGRestoreAndDLPPrecommitAbort(t *testing.T) {
	path := t.TempDir()
	db, abort := openBTGAtomicityDB(t, path)
	t.Cleanup(func() {
		if db != nil {
			_ = db.Close()
		}
	})
	shell, err := genRandomChannelShell()
	require.NoError(t, err)
	originalShell := *shell
	originalChannel := *shell.Chan
	// The generic channel fixture is already marked restored. Model the
	// unmarked shell produced from an SCB so the retry must add that guard.
	originalChannel.chanStatus = ChanStatusDefault
	freshShell := func() *ChannelShell {
		copyShell := originalShell
		copyChannel := originalChannel
		copyShell.Chan = &copyChannel
		return &copyShell
	}
	point := shell.Chan.FundingOutpoint
	peer := shell.Chan.IdentityPub

	abort.abortNext = true
	require.ErrorIs(t, db.ChannelStateDB().RestoreChannelShells(freshShell()),
		errBTGPrecommitAbort)
	require.NoError(t, db.Close())

	db, abort = openBTGAtomicityDB(t, path)
	var outpoint bytes.Buffer
	require.NoError(t, graphdb.WriteOutpoint(&outpoint, &point))
	chanID := lnwire.NewChanIDFromOutPoint(point)
	require.NoError(t, kvdb.View(db.Backend, func(tx kvdb.RTx) error {
		if outpoints := tx.ReadBucket(outpointBucket); outpoints != nil {
			require.Nil(t, outpoints.Get(outpoint.Bytes()))
		}
		if chanIDs := tx.ReadBucket(chanIDBucket); chanIDs != nil {
			require.Nil(t, chanIDs.Get(chanID[:]))
		}
		if nodes := tx.ReadBucket(nodeInfoBucket); nodes != nil {
			require.Nil(t, nodes.Get(peer.SerializeCompressed()))
		}
		return nil
	}, func() {}))
	_, err = db.ChannelStateDB().FetchChannel(point)
	require.True(t, errors.Is(err, ErrNoActiveChannels) ||
		errors.Is(err, ErrChannelNotFound), "unexpected fetch error: %v", err)
	_, err = db.ChannelStateDB().linkNodeDB.FetchLinkNode(peer)
	require.True(t, errors.Is(err, ErrLinkNodesNotFound) ||
		errors.Is(err, ErrNodeNotFound), "unexpected node error: %v", err)
	all, err := db.ChannelStateDB().FetchAllChannels()
	if !errors.Is(err, ErrNoActiveChannels) {
		require.NoError(t, err)
	}
	require.Empty(t, all)

	require.NoError(t, db.ChannelStateDB().RestoreChannelShells(freshShell()))
	require.NoError(t, db.Close())
	db, abort = openBTGAtomicityDB(t, path)
	channel, err := db.ChannelStateDB().FetchChannel(point)
	require.NoError(t, err)
	require.True(t, channel.HasChanStatus(ChanStatusRestored))
	live, err := db.ChannelStateDB().FetchAllOpenChannels()
	require.NoError(t, err)
	require.Empty(t, live)
	_, err = db.ChannelStateDB().linkNodeDB.FetchLinkNode(peer)
	require.NoError(t, err)

	privatePoint, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	commitPoint := privatePoint.PubKey()
	require.False(t, commitPoint.IsEqual(peer))
	abort.abortNext = true
	require.ErrorIs(t, channel.MarkDataLoss(commitPoint),
		errBTGPrecommitAbort)
	require.NoError(t, db.Close())
	db, _ = openBTGAtomicityDB(t, path)
	channel, err = db.ChannelStateDB().FetchChannel(point)
	require.NoError(t, err)
	require.False(t, channel.HasChanStatus(ChanStatusLocalDataLoss))
	_, err = channel.DataLossCommitPoint()
	require.ErrorIs(t, err, ErrNoCommitPoint)

	require.NoError(t, channel.MarkDataLoss(commitPoint))
	require.NoError(t, db.Close())
	db, _ = openBTGAtomicityDB(t, path)
	channel, err = db.ChannelStateDB().FetchChannel(point)
	require.NoError(t, err)
	require.True(t, channel.HasChanStatus(ChanStatusRestored))
	require.True(t, channel.HasChanStatus(ChanStatusLocalDataLoss))
	storedPoint, err := channel.DataLossCommitPoint()
	require.NoError(t, err)
	require.True(t, storedPoint.IsEqual(commitPoint))

	// Reimporting the original SCB must preserve DLP state. A changed
	// recovery field must fail without altering the persisted point.
	require.NoError(t, db.ChannelStateDB().RestoreChannelShells(freshShell()))
	conflict := freshShell()
	conflict.Chan.Capacity++
	require.ErrorIs(t, db.ChannelStateDB().RestoreChannelShells(conflict),
		ErrRestoredShellConflict)
	require.NoError(t, db.Close())
	db, _ = openBTGAtomicityDB(t, path)
	channel, err = db.ChannelStateDB().FetchChannel(point)
	require.NoError(t, err)
	require.Equal(t, originalChannel.Capacity, channel.Capacity)
	require.Equal(t, originalChannel.LocalChanCfg.CsvDelay,
		channel.LocalChanCfg.CsvDelay)
	require.Equal(t, originalChannel.LocalChanCfg.PaymentBasePoint.Index,
		channel.LocalChanCfg.PaymentBasePoint.Index)
	require.True(t, channel.HasChanStatus(ChanStatusRestored))
	require.True(t, channel.HasChanStatus(ChanStatusLocalDataLoss))
	storedPoint, err = channel.DataLossCommitPoint()
	require.NoError(t, err)
	require.True(t, storedPoint.IsEqual(commitPoint))
	live, err = db.ChannelStateDB().FetchAllOpenChannels()
	require.NoError(t, err)
	require.Empty(t, live)
	require.NoError(t, db.Close())
	db = nil
}
