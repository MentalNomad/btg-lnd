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
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/lightningnetwork/lnd/kvdb"
	"github.com/stretchr/testify/require"
)

const btgDLPReady = "BTG_DLP_PRECOMMIT_READY"

// btgKillBackend pauses after MarkDataLoss has written into a real Bolt
// transaction, before the callback can return and allow Bolt to commit it.
// Only the child test process uses this wrapper.
type btgKillBackend struct {
	kvdb.Backend
	blockNext bool
}

func (b *btgKillBackend) Update(f func(kvdb.RwTx) error,
	reset func()) error {

	if !b.blockNext {
		return b.Backend.Update(f, reset)
	}
	b.blockNext = false
	return b.Backend.Update(func(tx kvdb.RwTx) error {
		if err := f(tx); err != nil {
			return err
		}
		if _, err := fmt.Fprintln(os.Stdout, btgDLPReady); err != nil {
			return err
		}
		select {
		case <-time.After(10 * time.Minute):
			return errors.New("synthetic precommit kill did not arrive")
		}
	}, reset)
}

// TestBTGMarkDataLossKillChild runs only as the owned subprocess of the
// parent test. The parent provides a disposable DB path and synthetic public
// commit point, never a live wallet or peer identity.
func TestBTGMarkDataLossKillChild(t *testing.T) {
	if os.Getenv("BTG_DLP_KILL_CHILD") != "1" {
		t.Skip("helper process only")
	}
	path := os.Getenv("BTG_DLP_KILL_DB")
	require.True(t, filepath.IsAbs(path))
	const testDirPrefix = "TestBTGMarkDataLossKilledBeforeCommit"
	require.True(t,
		strings.HasPrefix(filepath.Base(path), testDirPrefix) ||
			strings.HasPrefix(filepath.Base(filepath.Dir(path)),
				testDirPrefix))
	realPath, err := filepath.EvalSymlinks(path)
	require.NoError(t, err)
	require.Equal(t, path, realPath)
	pointHex := os.Getenv("BTG_DLP_KILL_POINT")
	pointBytes, err := hex.DecodeString(pointHex)
	require.NoError(t, err)
	commitPoint, err := btcec.ParsePubKey(pointBytes)
	require.NoError(t, err)

	backend, err := kvdb.GetBoltBackend(&kvdb.BoltBackendConfig{
		DBPath: path, DBFileName: dbName,
		DBTimeout: kvdb.DefaultDBTimeout,
	})
	require.NoError(t, err)
	wrapped := &btgKillBackend{Backend: backend}
	db, err := CreateWithBackend(wrapped)
	if err != nil {
		_ = backend.Close()
	}
	require.NoError(t, err)
	defer db.Close()

	channels, err := db.ChannelStateDB().FetchAllChannels()
	require.NoError(t, err)
	require.Len(t, channels, 1)
	wrapped.blockNext = true
	err = channels[0].MarkDataLoss(commitPoint)
	require.ErrorContains(t, err, "synthetic precommit kill did not arrive")
}

// TestBTGMarkDataLossKilledBeforeCommit uses SIGKILL only on its own helper
// test process while that process holds an uncommitted disposable Bolt update.
// A new process-independent DB handle must see neither DLP status nor point;
// a sequential retry must persist both.
func TestBTGMarkDataLossKilledBeforeCommit(t *testing.T) {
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
	require.NoError(t, db.ChannelStateDB().RestoreChannelShells(shell))
	require.NoError(t, db.Close())

	privatePoint, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	commitPoint := privatePoint.PubKey()
	child := exec.Command(os.Args[0],
		"-test.run=^TestBTGMarkDataLossKillChild$",
	)
	child.Env = append(os.Environ(),
		"BTG_DLP_KILL_CHILD=1",
		"BTG_DLP_KILL_DB="+path,
		"BTG_DLP_KILL_POINT="+hex.EncodeToString(
			commitPoint.SerializeCompressed()),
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
			if line == btgDLPReady {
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
		ready <- fmt.Errorf("helper exited before precommit boundary: %s",
			strings.Join(lines, " | "))
	}()
	select {
	case err := <-ready:
		require.NoError(t, err)
	case <-time.After(30 * time.Second):
		t.Fatal("helper did not reach precommit boundary")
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
	channel, err := db.ChannelStateDB().FetchChannel(point)
	require.NoError(t, err)
	require.True(t, channel.HasChanStatus(ChanStatusRestored))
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
}
