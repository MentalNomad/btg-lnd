//go:build linux

package channeldb

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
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
)

const btgPostcommitReady = "BTG_POSTCOMMIT_BEFORE_ACK_READY"

// btgPostcommitBackend blocks inside Bolt's OnCommit handler. Bolt invokes
// this handler after writing metadata and closing the committed transaction,
// but before Update returns to RestoreChannelShells or MarkDataLoss.
type btgPostcommitBackend struct {
	kvdb.Backend
	blockNext bool
}

func (b *btgPostcommitBackend) Update(f func(kvdb.RwTx) error,
	reset func()) error {

	if !b.blockNext {
		return b.Backend.Update(f, reset)
	}
	b.blockNext = false
	return b.Backend.Update(func(tx kvdb.RwTx) error {
		if err := f(tx); err != nil {
			return err
		}
		tx.OnCommit(func() {
			if _, err := fmt.Fprintln(os.Stdout, btgPostcommitReady); err != nil {
				panic(err)
			}
			<-time.After(2 * time.Minute)
			panic("synthetic postcommit kill did not arrive")
		})
		return nil
	}, reset)
}

// TestBTGPostcommitKillChild runs only as the parent test's owned helper. All
// identities are synthetic; no wallet, SCB or peer is opened.
func TestBTGPostcommitKillChild(t *testing.T) {
	mode := os.Getenv("BTG_POSTCOMMIT_CHILD")
	if mode == "" {
		t.Skip("helper process only")
	}
	require.Contains(t, []string{"shell", "dlp"}, mode)
	path := os.Getenv("BTG_POSTCOMMIT_DB")
	require.True(t, filepath.IsAbs(path))
	const prefix = "TestBTGRestoreAndDLPPostcommitKilledBeforeAck"
	require.True(t, strings.HasPrefix(filepath.Base(path), prefix) ||
		strings.HasPrefix(filepath.Base(filepath.Dir(path)), prefix))
	realPath, err := filepath.EvalSymlinks(path)
	require.NoError(t, err)
	require.Equal(t, path, realPath)
	hashBytes, err := hex.DecodeString(os.Getenv("BTG_POSTCOMMIT_HASH"))
	require.NoError(t, err)
	require.Len(t, hashBytes, 32)
	index, err := strconv.ParseUint(os.Getenv("BTG_POSTCOMMIT_INDEX"),
		10, 32)
	require.NoError(t, err)
	peerBytes, err := hex.DecodeString(os.Getenv("BTG_POSTCOMMIT_PEER"))
	require.NoError(t, err)
	peer, err := btcec.ParsePubKey(peerBytes)
	require.NoError(t, err)

	backend, err := kvdb.GetBoltBackend(&kvdb.BoltBackendConfig{
		DBPath: path, DBFileName: dbName,
		DBTimeout: kvdb.DefaultDBTimeout,
	})
	require.NoError(t, err)
	wrapped := &btgPostcommitBackend{Backend: backend}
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
		wrapped.blockNext = true
		require.NoError(t, db.ChannelStateDB().RestoreChannelShells(shell))
	} else {
		pointBytes, err := hex.DecodeString(
			os.Getenv("BTG_POSTCOMMIT_POINT"),
		)
		require.NoError(t, err)
		commitPoint, err := btcec.ParsePubKey(pointBytes)
		require.NoError(t, err)
		channels, err := db.ChannelStateDB().FetchAllChannels()
		require.NoError(t, err)
		require.Len(t, channels, 1)
		require.Equal(t, uint32(index),
			channels[0].FundingOutpoint.Index)
		require.Equal(t, hashBytes,
			channels[0].FundingOutpoint.Hash[:])
		wrapped.blockNext = true
		require.NoError(t, channels[0].MarkDataLoss(commitPoint))
	}
	t.Fatal("owned postcommit child returned without being killed")
}

func btgKillAfterPostcommit(t *testing.T, path, mode string,
	pointHash []byte, index uint32, peer, commitPoint *btcec.PublicKey) {

	t.Helper()
	child := exec.Command(os.Args[0],
		"-test.run=^TestBTGPostcommitKillChild$",
	)
	child.Env = append(os.Environ(),
		"BTG_POSTCOMMIT_CHILD="+mode,
		"BTG_POSTCOMMIT_DB="+path,
		"BTG_POSTCOMMIT_HASH="+hex.EncodeToString(pointHash),
		"BTG_POSTCOMMIT_INDEX="+strconv.FormatUint(uint64(index), 10),
		"BTG_POSTCOMMIT_PEER="+hex.EncodeToString(
			peer.SerializeCompressed()),
	)
	if commitPoint != nil {
		child.Env = append(child.Env, "BTG_POSTCOMMIT_POINT="+
			hex.EncodeToString(commitPoint.SerializeCompressed()))
	}
	stdout, err := child.StdoutPipe()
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
		var lines []string
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == btgPostcommitReady {
				ready <- nil
				return
			}
			if len(lines) < 8 {
				lines = append(lines, line)
			}
		}
		if err := scanner.Err(); err != nil {
			ready <- err
			return
		}
		ready <- fmt.Errorf("helper exited before postcommit boundary: %s",
			strings.Join(lines, " | "))
	}()
	select {
	case err := <-ready:
		require.NoError(t, err)
	case <-time.After(30 * time.Second):
		t.Fatal("helper did not reach postcommit boundary")
	}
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

// TestBTGRestoreAndDLPPostcommitKilledBeforeAck kills only owned helpers
// after Bolt commits each disposable shell/DLP update but before either API
// call returns. It does not interrupt the write/sync phase or use a live peer.
func TestBTGRestoreAndDLPPostcommitKilledBeforeAck(t *testing.T) {
	path := t.TempDir()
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
	require.NoError(t, db.Close())
	db = nil

	btgKillAfterPostcommit(t, path, "shell", point.Hash[:], point.Index,
		peer, nil)
	db, _ = openBTGAtomicityDB(t, path)
	channel, err := db.ChannelStateDB().FetchChannel(point)
	require.NoError(t, err)
	require.True(t, channel.HasChanStatus(ChanStatusRestored))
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
	require.NoError(t, db.Close())
	db = nil

	privatePoint, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	commitPoint := privatePoint.PubKey()
	btgKillAfterPostcommit(t, path, "dlp", point.Hash[:], point.Index,
		peer, commitPoint)
	db, _ = openBTGAtomicityDB(t, path)
	channel, err = db.ChannelStateDB().FetchChannel(point)
	require.NoError(t, err)
	require.True(t, channel.HasChanStatus(ChanStatusRestored))
	require.True(t, channel.HasChanStatus(ChanStatusLocalDataLoss))
	storedPoint, err := channel.DataLossCommitPoint()
	require.NoError(t, err)
	require.True(t, storedPoint.IsEqual(commitPoint))
	live, err = db.ChannelStateDB().FetchAllOpenChannels()
	require.NoError(t, err)
	require.Empty(t, live)
	require.NoError(t, db.Close())
	db = nil
}
