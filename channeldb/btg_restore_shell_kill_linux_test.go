//go:build linux

package channeldb

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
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

const btgShellReady = "BTG_SHELL_PRECOMMIT_READY"

// btgShellKillBackend pauses after the real RestoreChannelShells callback has
// inserted its shell, link node and indexes into a disposable Bolt transaction,
// but before Bolt can commit. Only the owned child process uses this backend.
type btgShellKillBackend struct {
	kvdb.Backend
	blockNext bool
}

func (b *btgShellKillBackend) Update(f func(kvdb.RwTx) error,
	reset func()) error {

	if !b.blockNext {
		return b.Backend.Update(f, reset)
	}
	b.blockNext = false
	return b.Backend.Update(func(tx kvdb.RwTx) error {
		if err := f(tx); err != nil {
			return err
		}
		if _, err := fmt.Fprintln(os.Stdout, btgShellReady); err != nil {
			return err
		}
		select {
		case <-time.After(10 * time.Minute):
			return errors.New("synthetic shell precommit kill did not arrive")
		}
	}, reset)
}

// TestBTGRestoreShellKillChild runs only as the parent test's owned helper.
// Its channel outpoint and peer key are synthetic public values; it never
// loads a wallet, SCB or live peer.
func TestBTGRestoreShellKillChild(t *testing.T) {
	if os.Getenv("BTG_SHELL_KILL_CHILD") != "1" {
		t.Skip("helper process only")
	}
	path := os.Getenv("BTG_SHELL_KILL_DB")
	require.True(t, filepath.IsAbs(path))
	const testDirPrefix = "TestBTGRestoreShellKilledBeforeCommit"
	require.True(t,
		strings.HasPrefix(filepath.Base(path), testDirPrefix) ||
			strings.HasPrefix(filepath.Base(filepath.Dir(path)),
				testDirPrefix))
	realPath, err := filepath.EvalSymlinks(path)
	require.NoError(t, err)
	require.Equal(t, path, realPath)
	hashBytes, err := hex.DecodeString(os.Getenv("BTG_SHELL_KILL_HASH"))
	require.NoError(t, err)
	require.Len(t, hashBytes, 32)
	index, err := strconv.ParseUint(os.Getenv("BTG_SHELL_KILL_INDEX"), 10, 32)
	require.NoError(t, err)
	peerBytes, err := hex.DecodeString(os.Getenv("BTG_SHELL_KILL_PEER"))
	require.NoError(t, err)
	peer, err := btcec.ParsePubKey(peerBytes)
	require.NoError(t, err)

	backend, err := kvdb.GetBoltBackend(&kvdb.BoltBackendConfig{
		DBPath: path, DBFileName: dbName,
		DBTimeout: kvdb.DefaultDBTimeout,
	})
	require.NoError(t, err)
	wrapped := &btgShellKillBackend{Backend: backend}
	db, err := CreateWithBackend(wrapped)
	if err != nil {
		_ = backend.Close()
	}
	require.NoError(t, err)
	defer db.Close()
	shell, err := genRandomChannelShell()
	require.NoError(t, err)
	copy(shell.Chan.FundingOutpoint.Hash[:], hashBytes)
	shell.Chan.FundingOutpoint.Index = uint32(index)
	shell.Chan.IdentityPub = peer
	shell.Chan.chanStatus = ChanStatusDefault
	wrapped.blockNext = true
	err = db.ChannelStateDB().RestoreChannelShells(shell)
	require.ErrorContains(t, err,
		"synthetic shell precommit kill did not arrive")
}

// TestBTGRestoreShellKilledBeforeCommit sends SIGKILL only to the helper while
// its disposable Bolt update is uncommitted. A new handle must find no shell,
// link node or indexes; sequential retry must persist the restored shell.
func TestBTGRestoreShellKilledBeforeCommit(t *testing.T) {
	path := t.TempDir()
	db, _ := openBTGAtomicityDB(t, path)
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
	require.NoError(t, db.Close())
	db = nil

	child := exec.Command(os.Args[0],
		"-test.run=^TestBTGRestoreShellKillChild$",
	)
	child.Env = append(os.Environ(),
		"BTG_SHELL_KILL_CHILD=1",
		"BTG_SHELL_KILL_DB="+path,
		"BTG_SHELL_KILL_HASH="+hex.EncodeToString(point.Hash[:]),
		"BTG_SHELL_KILL_INDEX="+strconv.FormatUint(
			uint64(point.Index), 10),
		"BTG_SHELL_KILL_PEER="+hex.EncodeToString(
			peer.SerializeCompressed()),
	)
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
			if line == btgShellReady {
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
		ready <- fmt.Errorf("helper exited before shell precommit: %s",
			strings.Join(lines, " | "))
	}()
	select {
	case err := <-ready:
		require.NoError(t, err)
	case <-time.After(30 * time.Second):
		t.Fatal("helper did not reach shell precommit boundary")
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

	db, _ = openBTGAtomicityDB(t, path)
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
		if open := tx.ReadBucket(openChannelBucket); open != nil {
			require.Nil(t,
				open.NestedReadBucket(peer.SerializeCompressed()))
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

	require.NoError(t, db.ChannelStateDB().RestoreChannelShells(shell))
	require.NoError(t, db.Close())
	db = nil
	db, _ = openBTGAtomicityDB(t, path)
	channel, err := db.ChannelStateDB().FetchChannel(point)
	require.NoError(t, err)
	require.True(t, channel.HasChanStatus(ChanStatusRestored))
	live, err := db.ChannelStateDB().FetchAllOpenChannels()
	require.NoError(t, err)
	require.Empty(t, live)
	_, err = db.ChannelStateDB().linkNodeDB.FetchLinkNode(peer)
	require.NoError(t, err)
	require.NoError(t, kvdb.View(db.Backend, func(tx kvdb.RTx) error {
		outpoints := tx.ReadBucket(outpointBucket)
		chanIDs := tx.ReadBucket(chanIDBucket)
		require.NotNil(t, outpoints)
		require.NotNil(t, chanIDs)
		require.NotNil(t, outpoints.Get(outpoint.Bytes()))
		require.NotNil(t, chanIDs.Get(chanID[:]))
		return nil
	}, func() {}))
}
