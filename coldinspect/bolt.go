package coldinspect

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcwallet/walletdb"
	_ "github.com/btcsuite/btcwallet/walletdb/bdb"
	"github.com/lightningnetwork/lnd/channeldb"
	"github.com/lightningnetwork/lnd/kvdb"
)

const stoppedDBOpenTimeout = 2 * time.Second

// SnapshotStoppedBoltFiles opens two existing Bolt files read-only, gathers
// cold evidence, closes them, and verifies their identity and bytes stayed
// unchanged. The caller must stop the owner processes and verify file/network
// provenance. This function does not contact Core or clear nursery markers.
func SnapshotStoppedBoltFiles(channelPath, walletPath string,
	chainHash *chainhash.Hash, params *chaincfg.Params) (*Evidence, error) {

	if chainHash == nil || params == nil || params.GenesisHash == nil ||
		*chainHash != *params.GenesisHash {

		return nil, fmt.Errorf("%w: missing or mismatched chain inputs",
			ErrEvidenceConflict)
	}
	channelInfo, channelHash, err := inspectFile(channelPath)
	if err != nil {
		return nil, err
	}
	walletInfo, walletHash, err := inspectFile(walletPath)
	if err != nil {
		return nil, err
	}
	if os.SameFile(channelInfo, walletInfo) {
		return nil, fmt.Errorf("%w: channel and wallet files are identical",
			ErrEvidenceConflict)
	}

	channelBackend, err := kvdb.Open(
		kvdb.BoltBackendName, channelPath, false, stoppedDBOpenTimeout,
		true,
	)
	if err != nil {
		return nil, err
	}
	channelDB, err := channeldb.CreateWithBackend(
		channelBackend, channeldb.OptionNoMigration(true),
	)
	if err != nil {
		_ = channelBackend.Close()
		return nil, err
	}
	walletDB, err := walletdb.Open(
		"bdb", walletPath, false, stoppedDBOpenTimeout, true,
	)
	if err != nil {
		_ = channelDB.Close()
		return nil, err
	}
	evidence, snapshotErr := snapshotColdEvidence(
		channelDB, walletDB, chainHash, params,
	)
	walletCloseErr := walletDB.Close()
	channelCloseErr := channelDB.Close()
	if err := errors.Join(snapshotErr, walletCloseErr, channelCloseErr); err != nil {
		return nil, err
	}

	channelAfterInfo, channelAfterHash, err := inspectFile(channelPath)
	if err != nil {
		return nil, err
	}
	walletAfterInfo, walletAfterHash, err := inspectFile(walletPath)
	if err != nil {
		return nil, err
	}
	if !os.SameFile(channelInfo, channelAfterInfo) ||
		!os.SameFile(walletInfo, walletAfterInfo) ||
		channelHash != channelAfterHash || walletHash != walletAfterHash {

		return nil, fmt.Errorf("%w: database file changed during inspection",
			ErrEvidenceConflict)
	}
	return evidence, nil
}

func inspectFile(path string) (os.FileInfo, [sha256.Size]byte, error) {
	var empty [sha256.Size]byte
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, empty, fmt.Errorf("%w: expected absolute clean DB path",
			ErrEvidenceConflict)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, empty, err
	}
	if !info.Mode().IsRegular() {
		return nil, empty, fmt.Errorf("%w: DB path is not a regular file",
			ErrEvidenceConflict)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, empty, err
	}
	hash := sha256.New()
	_, copyErr := io.Copy(hash, f)
	closeErr := f.Close()
	if err := errors.Join(copyErr, closeErr); err != nil {
		return nil, empty, err
	}
	var digest [sha256.Size]byte
	copy(digest[:], hash.Sum(nil))
	return info, digest, nil
}
