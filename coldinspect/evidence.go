// Package coldinspect gathers read-only evidence from stopped channel and
// wallet databases. Its results never authorize publication or marker removal.
package coldinspect

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/wire"
	"github.com/btcsuite/btcwallet/wallet"
	"github.com/btcsuite/btcwallet/walletdb"
	"github.com/btcsuite/btcwallet/wtxmgr"
	"github.com/lightningnetwork/lnd/channeldb"
	"github.com/lightningnetwork/lnd/contractcourt"
	"github.com/lightningnetwork/lnd/kvdb"
)

var ErrEvidenceConflict = errors.New("cold publication evidence is inconsistent")

// WalletRelation identifies direct marker inputs and an exact signed journal
// match for one wallet-unmined transaction. JournalPresent is false when the
// current journal has no entry for that txid; it says nothing about whether
// the transaction was ever sent.
type WalletRelation struct {
	TxID           chainhash.Hash
	MarkedInputs   []wire.OutPoint
	JournalPresent bool
}

// Evidence retains every validated channel and wallet record. JournalOnly
// lists journal txids absent from this wallet's current unmined snapshot;
// sweeper transactions may legitimately be absent there. Signed witnesses and
// admission tokens are private. No field grants send or retirement authority.
type Evidence struct {
	Channel     *contractcourt.ColdNurseryPublicationSnapshot
	Wallet      []wtxmgr.UnminedSnapshot
	Relations   []WalletRelation
	JournalOnly []chainhash.Hash
}

// snapshotColdEvidence reads a current-schema channel DB and an already-open
// wallet DB in separate, sequential read views. Its caller holds both handles
// read-only. Even exact matches cannot prove that an old transaction was never
// sent or authorize publication while Core remains unreconciled.
func snapshotColdEvidence(channelDB *channeldb.DB, walletDB walletdb.DB,
	chainHash *chainhash.Hash, params *chaincfg.Params) (*Evidence, error) {

	if channelDB == nil || walletDB == nil || chainHash == nil ||
		params == nil || params.GenesisHash == nil ||
		*chainHash != *params.GenesisHash {

		return nil, fmt.Errorf("%w: missing or mismatched database inputs",
			ErrEvidenceConflict)
	}

	err := kvdb.View(channelDB, func(tx kvdb.RTx) error {
		var meta channeldb.Meta
		if err := channeldb.FetchMeta(&meta, tx); err != nil {
			return err
		}
		if meta.DbVersionNumber != channeldb.LatestDBVersion() {
			return fmt.Errorf("%w: channel DB version %d, expected %d",
				ErrEvidenceConflict, meta.DbVersionNumber,
				channeldb.LatestDBVersion())
		}
		return channeldb.EnsureNoTombstone(tx)
	}, func() {})
	if err != nil {
		return nil, err
	}

	store, err := contractcourt.NewNurseryStore(chainHash, channelDB)
	if err != nil {
		return nil, err
	}
	channel, err := store.SnapshotColdPublication()
	if err != nil {
		return nil, err
	}
	walletTxs, err := wallet.SnapshotUnminedTxsFromDB(walletDB, params)
	if err != nil {
		return nil, err
	}
	return joinSnapshots(channel, walletTxs)
}

func joinSnapshots(channel *contractcourt.ColdNurseryPublicationSnapshot,
	walletTxs []wtxmgr.UnminedSnapshot) (*Evidence, error) {

	if channel == nil || len(channel.Offers) > 10_000 ||
		len(channel.Intents) > 10_000 || len(walletTxs) > 10_000 {

		return nil, ErrEvidenceConflict
	}
	marked := make(map[wire.OutPoint]struct{}, len(channel.Offers))
	for _, offer := range channel.Offers {
		if _, exists := marked[offer.OutPoint]; exists {
			return nil, ErrEvidenceConflict
		}
		marked[offer.OutPoint] = struct{}{}
	}
	journal := make(map[chainhash.Hash]*wire.MsgTx, len(channel.Intents))
	for _, intent := range channel.Intents {
		if intent.Record.Tx == nil ||
			intent.Record.Tx.TxHash() != intent.TxID {

			return nil, ErrEvidenceConflict
		}
		if _, exists := journal[intent.TxID]; exists {
			return nil, ErrEvidenceConflict
		}
		journal[intent.TxID] = intent.Record.Tx
	}

	evidence := &Evidence{Channel: channel, Wallet: walletTxs}
	seenWallet := make(map[chainhash.Hash]struct{}, len(walletTxs))
	for _, entry := range walletTxs {
		if entry.Tx == nil || entry.Tx.TxHash() != entry.TxID {
			return nil, ErrEvidenceConflict
		}
		if _, exists := seenWallet[entry.TxID]; exists {
			return nil, ErrEvidenceConflict
		}
		seenWallet[entry.TxID] = struct{}{}
		relation := WalletRelation{TxID: entry.TxID}
		for _, input := range entry.Tx.TxIn {
			if _, found := marked[input.PreviousOutPoint]; found {
				relation.MarkedInputs = append(relation.MarkedInputs,
					input.PreviousOutPoint)
			}
		}
		if journalTx, found := journal[entry.TxID]; found {
			walletBytes, err := serializeTx(entry.Tx)
			if err != nil {
				return nil, err
			}
			journalBytes, err := serializeTx(journalTx)
			if err != nil {
				return nil, err
			}
			if !bytes.Equal(walletBytes, journalBytes) {
				return nil, fmt.Errorf("%w: witness mismatch for %v",
					ErrEvidenceConflict, entry.TxID)
			}
			relation.JournalPresent = true
		}
		evidence.Relations = append(evidence.Relations, relation)
	}
	for _, intent := range channel.Intents {
		if _, found := seenWallet[intent.TxID]; !found {
			evidence.JournalOnly = append(
				evidence.JournalOnly, intent.TxID,
			)
		}
	}
	return evidence, nil
}

func serializeTx(tx *wire.MsgTx) ([]byte, error) {
	var buf bytes.Buffer
	if err := tx.Serialize(&buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
