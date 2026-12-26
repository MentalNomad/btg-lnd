//go:build linux

package channeldb

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	graphdb "github.com/lightningnetwork/lnd/graph/db"
	"github.com/lightningnetwork/lnd/kvdb"
	"github.com/lightningnetwork/lnd/lnwire"
	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"
)

const btgIncommitReady = "BTG_INCOMMIT_CALLBACK_DONE"

// The extra data keeps Bolt busy writing dirty pages after it grows the DB
// file. The parent kills its child when it observes that growth. Growth occurs
// in Tx.Commit after the application callback, before the meta page write.
type btgIncommitBackend struct {
	kvdb.Backend
	padNext bool
	gate    io.Reader
}

func (b *btgIncommitBackend) Update(f func(kvdb.RwTx) error,
	reset func()) error {

	if !b.padNext {
		return b.Backend.Update(f, reset)
	}
	b.padNext = false
	return b.Backend.Update(func(tx kvdb.RwTx) error {
		if err := f(tx); err != nil {
			return err
		}
		bucket, err := tx.CreateTopLevelBucket([]byte("btg-incommit-test-pad"))
		if err != nil {
			return err
		}
		value := bytes.Repeat([]byte{0x5a}, 1<<20)
		for i := uint32(0); i < 128; i++ {
			var key [4]byte
			binary.BigEndian.PutUint32(key[:], i)
			if err := bucket.Put(key[:], value); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintln(os.Stdout, btgIncommitReady); err != nil {
			return err
		}
		var release [1]byte
		_, err = io.ReadFull(b.gate, release[:])
		if err != nil {
			return err
		}
		if release[0] != 'G' {
			return errors.New("unexpected in-commit gate byte")
		}
		return nil
	}, reset)
}

// TestBTGIncommitKillChild is an owned helper using a disposable Bolt DB and
// synthetic channel identities. It must be killed before the API returns.
func TestBTGIncommitKillChild(t *testing.T) {
	mode := os.Getenv("BTG_INCOMMIT_CHILD")
	if mode == "" {
		t.Skip("helper process only")
	}
	require.Contains(t, []string{"shell", "dlp"}, mode)
	path := os.Getenv("BTG_INCOMMIT_DB")
	require.True(t, filepath.IsAbs(path))
	const prefix = "TestBTGRestoreAndDLPKilledDuringBoltCommit"
	require.True(t, strings.HasPrefix(filepath.Base(path), prefix) ||
		strings.HasPrefix(filepath.Base(filepath.Dir(path)), prefix))
	realPath, err := filepath.EvalSymlinks(path)
	require.NoError(t, err)
	require.Equal(t, path, realPath)
	hashBytes, err := hex.DecodeString(os.Getenv("BTG_INCOMMIT_HASH"))
	require.NoError(t, err)
	require.Len(t, hashBytes, 32)
	index, err := strconv.ParseUint(os.Getenv("BTG_INCOMMIT_INDEX"), 10, 32)
	require.NoError(t, err)
	peerBytes, err := hex.DecodeString(os.Getenv("BTG_INCOMMIT_PEER"))
	require.NoError(t, err)
	peer, err := btcec.ParsePubKey(peerBytes)
	require.NoError(t, err)

	backend, err := kvdb.GetBoltBackend(&kvdb.BoltBackendConfig{
		DBPath: path, DBFileName: dbName,
		DBTimeout: kvdb.DefaultDBTimeout,
	})
	require.NoError(t, err)
	wrapped := &btgIncommitBackend{Backend: backend, gate: os.Stdin}
	db, err := CreateWithBackend(wrapped)
	if err != nil {
		_ = backend.Close()
	}
	require.NoError(t, err)
	defer db.Close()

	if mode == "shell" {
		shell, err := genRandomChannelShell()
		require.NoError(t, err)
		copy(shell.Chan.FundingOutpoint.Hash[:], hashBytes)
		shell.Chan.FundingOutpoint.Index = uint32(index)
		shell.Chan.IdentityPub = peer
		shell.Chan.chanStatus = ChanStatusDefault
		wrapped.padNext = true
		require.NoError(t, db.ChannelStateDB().RestoreChannelShells(shell))
	} else {
		pointBytes, err := hex.DecodeString(os.Getenv("BTG_INCOMMIT_POINT"))
		require.NoError(t, err)
		commitPoint, err := btcec.ParsePubKey(pointBytes)
		require.NoError(t, err)
		channels, err := db.ChannelStateDB().FetchAllChannels()
		require.NoError(t, err)
		require.Len(t, channels, 1)
		require.Equal(t, uint32(index), channels[0].FundingOutpoint.Index)
		require.Equal(t, hashBytes, channels[0].FundingOutpoint.Hash[:])
		wrapped.padNext = true
		require.NoError(t, channels[0].MarkDataLoss(commitPoint))
	}
	t.Fatal("owned in-commit child returned without being killed")
}

func btgKillDuringBoltCommit(t *testing.T, path, mode string,
	hash []byte, index uint32, peer, commitPoint *btcec.PublicKey) {

	t.Helper()
	child := exec.Command(os.Args[0], "-test.run=^TestBTGIncommitKillChild$")
	child.Env = append(os.Environ(),
		"BTG_INCOMMIT_CHILD="+mode,
		"BTG_INCOMMIT_DB="+path,
		"BTG_INCOMMIT_HASH="+hex.EncodeToString(hash),
		"BTG_INCOMMIT_INDEX="+strconv.FormatUint(uint64(index), 10),
		"BTG_INCOMMIT_PEER="+hex.EncodeToString(peer.SerializeCompressed()),
	)
	if commitPoint != nil {
		child.Env = append(child.Env, "BTG_INCOMMIT_POINT="+
			hex.EncodeToString(commitPoint.SerializeCompressed()))
	}
	stdout, err := child.StdoutPipe()
	require.NoError(t, err)
	stdin, err := child.StdinPipe()
	require.NoError(t, err)
	var stderr bytes.Buffer
	child.Stderr = &stderr
	require.NoError(t, child.Start())
	childDone := false
	t.Cleanup(func() {
		if !childDone && child.Process != nil {
			_ = child.Process.Kill()
			_ = child.Wait()
		}
	})
	ready := make(chan error, 1)
	go func() {
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			if strings.TrimSpace(scanner.Text()) == btgIncommitReady {
				ready <- nil
				return
			}
		}
		if err := scanner.Err(); err != nil {
			ready <- err
			return
		}
		ready <- errors.New("helper exited before in-commit gate")
	}()
	select {
	case err := <-ready:
		require.NoError(t, err)
	case <-time.After(30 * time.Second):
		t.Fatal("helper did not reach in-commit gate")
	}
	file := filepath.Join(path, dbName)
	before, err := os.Stat(file)
	require.NoError(t, err)
	_, err = stdin.Write([]byte{'G'})
	require.NoError(t, err)
	require.NoError(t, stdin.Close())
	deadline := time.Now().Add(30 * time.Second)
	observedGrowth := false
	for time.Now().Before(deadline) {
		after, statErr := os.Stat(file)
		require.NoError(t, statErr)
		if after.Size() > before.Size() {
			observedGrowth = true
			break
		}
		time.Sleep(200 * time.Microsecond)
	}
	require.True(t, observedGrowth, "Bolt commit did not grow the DB file")
	require.NoError(t, child.Process.Kill())
	err = child.Wait()
	childDone = true
	var exitErr *exec.ExitError
	require.ErrorAs(t, err, &exitErr)
	status, ok := exitErr.Sys().(syscall.WaitStatus)
	require.True(t, ok)
	require.True(t, status.Signaled())
	require.Equal(t, syscall.SIGKILL, status.Signal())
	require.Empty(t, stderr.String())
}

func btgCheckKilledBoltDB(t *testing.T, path string) {
	t.Helper()
	raw, err := bolt.Open(filepath.Join(path, dbName), 0600,
		&bolt.Options{ReadOnly: true, Timeout: 5 * time.Second})
	require.NoError(t, err)
	defer raw.Close()
	require.NoError(t, raw.View(func(tx *bolt.Tx) error {
		if tx.Bucket([]byte("btg-incommit-test-pad")) != nil {
			return errors.New("killed transaction's padding committed")
		}
		var firstErr error
		for checkErr := range tx.Check() {
			if firstErr == nil {
				firstErr = checkErr
			}
		}
		return firstErr
	}))
}

// TestBTGRestoreAndDLPKilledDuringBoltCommit kills an owned process after
// Bolt grows a disposable DB file but before a new meta page becomes valid.
// Recovery must expose the old transaction state, and a retry must succeed.
// SIGKILL does not model power loss or an externally stale whole-DB restore.
func TestBTGRestoreAndDLPKilledDuringBoltCommit(t *testing.T) {
	for _, mode := range []string{"shell", "dlp"} {
		t.Run(mode, func(t *testing.T) {
			path := t.TempDir()
			var disk syscall.Statfs_t
			require.NoError(t, syscall.Statfs(path, &disk))
			freeBytes := disk.Bavail * uint64(disk.Bsize)
			require.GreaterOrEqual(t, freeBytes, uint64(512<<20),
				"insufficient space for disposable Bolt padding")
			db, _ := openBTGAtomicityDB(t, path)
			t.Cleanup(func() {
				if db != nil {
					_ = db.Close()
				}
			})
			shell, err := genRandomChannelShell()
			require.NoError(t, err)
			point := shell.Chan.FundingOutpoint
			peer := shell.Chan.IdentityPub
			shell.Chan.chanStatus = ChanStatusDefault
			var baselineStatus ChannelStatus
			if mode == "dlp" {
				require.NoError(t, db.ChannelStateDB().RestoreChannelShells(shell))
				baseline, err := db.ChannelStateDB().FetchChannel(point)
				require.NoError(t, err)
				baselineStatus = baseline.chanStatus
			}
			require.NoError(t, db.Close())
			db = nil

			var commitPoint *btcec.PublicKey
			if mode == "dlp" {
				privatePoint, err := btcec.NewPrivateKey()
				require.NoError(t, err)
				commitPoint = privatePoint.PubKey()
			}
			btgKillDuringBoltCommit(t, path, mode, point.Hash[:],
				point.Index, peer, commitPoint)
			btgCheckKilledBoltDB(t, path)

			db, _ = openBTGAtomicityDB(t, path)
			if mode == "shell" {
				var outpoint bytes.Buffer
				require.NoError(t, graphdb.WriteOutpoint(&outpoint, &point))
				chanID := lnwire.NewChanIDFromOutPoint(point)
				require.NoError(t, kvdb.View(db.Backend,
					func(tx kvdb.RTx) error {
						if bucket := tx.ReadBucket(outpointBucket); bucket != nil {
							require.Nil(t, bucket.Get(outpoint.Bytes()))
						}
						if bucket := tx.ReadBucket(chanIDBucket); bucket != nil {
							require.Nil(t, bucket.Get(chanID[:]))
						}
						if bucket := tx.ReadBucket(nodeInfoBucket); bucket != nil {
							require.Nil(t, bucket.Get(peer.SerializeCompressed()))
						}
						if bucket := tx.ReadBucket(openChannelBucket); bucket != nil {
							require.Nil(t, bucket.NestedReadBucket(
								peer.SerializeCompressed()))
						}
						return nil
					}, func() {}))
				_, err = db.ChannelStateDB().FetchChannel(point)
				require.True(t, errors.Is(err, ErrNoActiveChannels) ||
					errors.Is(err, ErrChannelNotFound), "%v", err)
				_, err = db.ChannelStateDB().linkNodeDB.FetchLinkNode(peer)
				require.True(t, errors.Is(err, ErrLinkNodesNotFound) ||
					errors.Is(err, ErrNodeNotFound), "%v", err)
				all, err := db.ChannelStateDB().FetchAllChannels()
				if !errors.Is(err, ErrNoActiveChannels) {
					require.NoError(t, err)
				}
				require.Empty(t, all)
				require.NoError(t, db.ChannelStateDB().RestoreChannelShells(shell))
			} else {
				channel, err := db.ChannelStateDB().FetchChannel(point)
				require.NoError(t, err)
				require.Equal(t, baselineStatus, channel.chanStatus)
				require.True(t, channel.HasChanStatus(ChanStatusRestored))
				require.False(t, channel.HasChanStatus(ChanStatusLocalDataLoss))
				_, err = channel.DataLossCommitPoint()
				require.ErrorIs(t, err, ErrNoCommitPoint)
				require.NoError(t, channel.MarkDataLoss(commitPoint))
			}
			require.NoError(t, db.Close())
			db = nil
			db, _ = openBTGAtomicityDB(t, path)
			channel, err := db.ChannelStateDB().FetchChannel(point)
			require.NoError(t, err)
			require.True(t, channel.HasChanStatus(ChanStatusRestored))
			live, err := db.ChannelStateDB().FetchAllOpenChannels()
			require.NoError(t, err)
			require.Empty(t, live)
			if mode == "shell" {
				_, err = db.ChannelStateDB().linkNodeDB.FetchLinkNode(peer)
				require.NoError(t, err)
				var outpoint bytes.Buffer
				require.NoError(t, graphdb.WriteOutpoint(&outpoint, &point))
				chanID := lnwire.NewChanIDFromOutPoint(point)
				require.NoError(t, kvdb.View(db.Backend,
					func(tx kvdb.RTx) error {
						outpoints := tx.ReadBucket(outpointBucket)
						chanIDs := tx.ReadBucket(chanIDBucket)
						require.NotNil(t, outpoints)
						require.NotNil(t, chanIDs)
						require.NotNil(t, outpoints.Get(outpoint.Bytes()))
						require.NotNil(t, chanIDs.Get(chanID[:]))
						return nil
					}, func() {}))
			} else {
				require.True(t, channel.HasChanStatus(ChanStatusLocalDataLoss))
				stored, err := channel.DataLossCommitPoint()
				require.NoError(t, err)
				require.True(t, stored.IsEqual(commitPoint))
			}
		})
	}
}
