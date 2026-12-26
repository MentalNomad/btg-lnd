package coldinspect

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/btcsuite/btcd/btcjson"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/rpcclient"
	"github.com/btcsuite/btcd/wire"
	"github.com/lightningnetwork/lnd/contractcourt"
)

// CoreReader is the read-only subset of a Core RPC client needed to observe
// stopped publication evidence. The caller must supply an authenticated
// project-owned Core endpoint with finite RPC timeouts and verified network
// provenance. An RPC response cannot prove that a transaction was never sent.
type CoreReader interface {
	GetBlockChainInfo() (*btcjson.GetBlockChainInfoResult, error)
	GetBlockHash(int64) (*chainhash.Hash, error)
	GetRawTransactionVerbose(*chainhash.Hash) (*btcjson.TxRawResult, error)
	GetMempoolEntry(string) (*btcjson.GetMempoolEntryResult, error)
	GetTxOut(*chainhash.Hash, uint32, bool) (*btcjson.GetTxOutResult, error)
}

var _ CoreReader = (*rpcclient.Client)(nil)

// CoreOfferObservation records what one stable-tip RPC pass observed about a
// persisted nursery offer. ParentRawAvailable means Core returned exact
// parent bytes whose selected output matched the stored kid amount and
// descriptor script. ParentReportedBlockOnTip compares Core's parent block
// and confirmation height with the marker's recorded block. This is Core's
// report, not independent Merkle inclusion. A missing txout can mean spent or
// unknown. No flag authorizes marker retirement or a new Sweeper handoff.
type CoreOfferObservation struct {
	OutPoint                 wire.OutPoint
	RecordedBlockOnTip       bool
	ChainTxOutPresent        bool
	MempoolTxOutPresent      bool
	ParentRawAvailable       bool
	ParentReportedBlockOnTip bool
}

// CoreTransactionObservation records one journal or wallet transaction. If
// RawAvailable is false, Core may still have seen or mined the transaction.
// Core may omit confirmed transactions when its transaction index is off.
type CoreTransactionObservation struct {
	TxID                chainhash.Hash
	RawAvailable        bool
	MempoolEntryPresent bool
	BlockHash           *chainhash.Hash
	ReportedBlockOnTip  bool
}

// CoreObservation is an observational read only. It makes no clearance or
// publication decision; a stable tip does not make the separate DB and RPC
// reads atomic, and an intermediate reorg can return to the same tip.
type CoreObservation struct {
	Chain        string
	TipHash      chainhash.Hash
	TipHeight    int32
	Offers       []CoreOfferObservation
	Transactions []CoreTransactionObservation
}

const maxCoreObservedRecords = 1000

// ObserveCore gathers bounded Core chain, mempool and UTXO observations for
// every channel offer and every distinct journal or wallet transaction. It
// returns no partial result on an RPC error, inconsistent bytes or tip change.
// The caller must keep all identifiers and errors private.
func ObserveCore(evidence *Evidence, rpc CoreReader) (*CoreObservation, error) {
	if evidence == nil || rpc == nil || evidence.Channel == nil {
		return nil, ErrEvidenceConflict
	}
	if len(evidence.Channel.Offers)+len(evidence.Channel.Intents)+
		len(evidence.Wallet) > maxCoreObservedRecords {

		return nil, ErrEvidenceConflict
	}
	// Recheck caller-supplied records instead of trusting the exported slices
	// or relations. The stopped-file reader performs the same join first.
	joined, err := joinSnapshots(evidence.Channel, evidence.Wallet)
	if err != nil {
		return nil, err
	}
	if len(joined.Channel.Offers) != len(joined.Channel.Prevouts) {
		return nil, ErrEvidenceConflict
	}
	startChain, start, startHeight, err := readCoreTip(rpc)
	if err != nil {
		return nil, err
	}
	result := &CoreObservation{
		Chain:     startChain,
		TipHash:   start,
		TipHeight: startHeight,
		Offers: make([]CoreOfferObservation, 0,
			len(joined.Channel.Offers)),
		Transactions: make([]CoreTransactionObservation, 0,
			len(joined.Channel.Intents)+len(joined.Wallet)),
	}
	for index, offer := range joined.Channel.Offers {
		prevout := joined.Channel.Prevouts[index]
		if prevout.OutPoint != offer.OutPoint ||
			prevout.KidAmount <= 0 ||
			prevout.KidAmount != prevout.DescriptorOutput.Value ||
			len(prevout.DescriptorOutput.PkScript) == 0 {
			return nil, ErrEvidenceConflict
		}
		if offer.ConfHeight == 0 || offer.ConfHeight > uint32(startHeight) ||
			offer.ConfBlock == (chainhash.Hash{}) {

			return nil, ErrEvidenceConflict
		}
		canonical, err := rpc.GetBlockHash(int64(offer.ConfHeight))
		if err != nil {
			return nil, err
		}
		if canonical == nil {
			return nil, ErrEvidenceConflict
		}
		chainOut, err := rpc.GetTxOut(
			&offer.OutPoint.Hash, offer.OutPoint.Index, false,
		)
		if err != nil {
			return nil, err
		}
		if err := checkTxOutTip(chainOut, &start); err != nil {
			return nil, err
		}
		mempoolOut, err := rpc.GetTxOut(
			&offer.OutPoint.Hash, offer.OutPoint.Index, true,
		)
		if err != nil {
			return nil, err
		}
		if err := checkTxOutTip(mempoolOut, &start); err != nil {
			return nil, err
		}
		parentRaw, parentOnTip, err := observeOfferParent(
			rpc, offer, prevout, startHeight,
		)
		if err != nil {
			return nil, err
		}
		result.Offers = append(result.Offers, CoreOfferObservation{
			OutPoint:                 offer.OutPoint,
			RecordedBlockOnTip:       *canonical == offer.ConfBlock,
			ChainTxOutPresent:        chainOut != nil,
			MempoolTxOutPresent:      mempoolOut != nil,
			ParentRawAvailable:       parentRaw,
			ParentReportedBlockOnTip: parentOnTip,
		})
	}

	// Preserve deterministic order and inspect each distinct txid once.
	seen := make(map[chainhash.Hash]struct{},
		len(joined.Channel.Intents)+len(joined.Wallet))
	for _, intent := range joined.Channel.Intents {
		if _, found := seen[intent.TxID]; found {
			continue
		}
		seen[intent.TxID] = struct{}{}
		observation, err := observeTransaction(
			rpc, intent.TxID, intent.Record.Tx, startHeight,
		)
		if err != nil {
			return nil, err
		}
		result.Transactions = append(result.Transactions, observation)
	}
	for _, walletTx := range joined.Wallet {
		if _, found := seen[walletTx.TxID]; found {
			continue
		}
		seen[walletTx.TxID] = struct{}{}
		observation, err := observeTransaction(
			rpc, walletTx.TxID, walletTx.Tx, startHeight,
		)
		if err != nil {
			return nil, err
		}
		result.Transactions = append(result.Transactions, observation)
	}
	endChain, endHash, endHeight, err := readCoreTip(rpc)
	if err != nil {
		return nil, err
	}
	if endChain != startChain || endHash != start ||
		endHeight != startHeight {

		return nil, ErrEvidenceConflict
	}
	return result, nil
}

func observeOfferParent(rpc CoreReader, offer contractcourt.NurserySweepOffer,
	prevout contractcourt.ColdOfferPrevout, tipHeight int32) (
	bool, bool, error) {

	coreTx, err := rpc.GetRawTransactionVerbose(&offer.OutPoint.Hash)
	if rpcNotFound(err) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	if coreTx == nil || coreTx.Txid != offer.OutPoint.Hash.String() {
		return false, false, ErrEvidenceConflict
	}
	raw, err := hex.DecodeString(coreTx.Hex)
	if err != nil {
		return false, false, err
	}
	reader := bytes.NewReader(raw)
	var parent wire.MsgTx
	if err := parent.Deserialize(reader); err != nil || reader.Len() != 0 ||
		parent.TxHash() != offer.OutPoint.Hash {
		return false, false, ErrEvidenceConflict
	}
	var serialized bytes.Buffer
	if err := parent.Serialize(&serialized); err != nil ||
		!bytes.Equal(raw, serialized.Bytes()) ||
		uint64(offer.OutPoint.Index) >= uint64(len(parent.TxOut)) {
		return false, false, ErrEvidenceConflict
	}
	actual := parent.TxOut[offer.OutPoint.Index]
	if actual == nil || actual.Value != prevout.KidAmount ||
		actual.Value != prevout.DescriptorOutput.Value ||
		!bytes.Equal(actual.PkScript, prevout.DescriptorOutput.PkScript) {
		return false, false, ErrEvidenceConflict
	}
	if coreTx.BlockHash == "" {
		if coreTx.Confirmations != 0 {
			return false, false, ErrEvidenceConflict
		}
		return true, false, nil
	}
	if coreTx.Confirmations == 0 ||
		coreTx.Confirmations > uint64(tipHeight)+1 {
		return false, false, ErrEvidenceConflict
	}
	blockHash, err := chainhash.NewHashFromStr(coreTx.BlockHash)
	if err != nil || blockHash == nil {
		return false, false, ErrEvidenceConflict
	}
	claimedHeight := int64(tipHeight) + 1 -
		int64(coreTx.Confirmations)
	canonical, err := rpc.GetBlockHash(claimedHeight)
	if err != nil {
		return false, false, err
	}
	if canonical == nil {
		return false, false, ErrEvidenceConflict
	}
	return true, claimedHeight == int64(offer.ConfHeight) &&
		*canonical == *blockHash && *blockHash == offer.ConfBlock, nil
}

func readCoreTip(rpc CoreReader) (string, chainhash.Hash, int32, error) {
	var empty chainhash.Hash
	info, err := rpc.GetBlockChainInfo()
	if err != nil {
		return "", empty, 0, err
	}
	if info == nil || info.Chain == "" || info.Blocks < 0 {
		return "", empty, 0, ErrEvidenceConflict
	}
	hash, err := chainhash.NewHashFromStr(info.BestBlockHash)
	if err != nil || hash == nil {
		return "", empty, 0, ErrEvidenceConflict
	}
	return info.Chain, *hash, info.Blocks, nil
}

func checkTxOutTip(out *btcjson.GetTxOutResult,
	tip *chainhash.Hash) error {

	if out == nil {
		return nil
	}
	best, err := chainhash.NewHashFromStr(out.BestBlock)
	if err != nil || best == nil || *best != *tip {
		return ErrEvidenceConflict
	}
	return nil
}

func observeTransaction(rpc CoreReader, txID chainhash.Hash, expected *wire.MsgTx,
	tipHeight int32) (CoreTransactionObservation, error) {

	result := CoreTransactionObservation{TxID: txID}
	coreTx, err := rpc.GetRawTransactionVerbose(&txID)
	if err != nil && !rpcNotFound(err) {
		return result, err
	}
	if err == nil {
		if coreTx == nil || coreTx.Txid != txID.String() {
			return result, ErrEvidenceConflict
		}
		coreBytes, err := hex.DecodeString(coreTx.Hex)
		if err != nil {
			return result, err
		}
		expectedBytes, err := serializeTx(expected)
		if err != nil {
			return result, err
		}
		if !bytes.Equal(coreBytes, expectedBytes) {
			return result, fmt.Errorf("%w: Core bytes differ for %v",
				ErrEvidenceConflict, txID)
		}
		result.RawAvailable = true
		if coreTx.BlockHash != "" {
			blockHash, err := chainhash.NewHashFromStr(
				coreTx.BlockHash,
			)
			if err != nil {
				return result, err
			}
			if coreTx.Confirmations == 0 ||
				coreTx.Confirmations > uint64(tipHeight)+1 {

				return result, ErrEvidenceConflict
			}
			// Core reports the transaction's confirmation count at its
			// current tip. Derive the claimed height and compare the
			// reported block with the canonical hash at that height.
			// This avoids parsing a BTG Equihash nonce through Bitcoin's
			// verbose-header JSON type. It does not prove Merkle inclusion.
			claimedHeight := int64(tipHeight) + 1 -
				int64(coreTx.Confirmations)
			canonical, err := rpc.GetBlockHash(claimedHeight)
			if err != nil {
				return result, err
			}
			if canonical == nil {
				return result, ErrEvidenceConflict
			}
			result.BlockHash = blockHash
			result.ReportedBlockOnTip = *canonical == *blockHash
		} else if coreTx.Confirmations != 0 {
			return result, ErrEvidenceConflict
		}
	}
	mempoolEntry, err := rpc.GetMempoolEntry(txID.String())
	if err != nil && !rpcNotFound(err) {
		return result, err
	}
	if err == nil {
		if mempoolEntry == nil || !result.RawAvailable ||
			result.BlockHash != nil {

			return result, ErrEvidenceConflict
		}
		result.MempoolEntryPresent = true
	}
	return result, nil
}

func rpcNotFound(err error) bool {
	var rpcErr *btcjson.RPCError
	return errors.As(err, &rpcErr) &&
		rpcErr.Code == btcjson.ErrRPCNoTxInfo
}
