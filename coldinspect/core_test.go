package coldinspect

import (
	"encoding/hex"
	"errors"
	"testing"

	"github.com/btcsuite/btcd/btcjson"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/wire"
	"github.com/btcsuite/btcwallet/wtxmgr"
	"github.com/lightningnetwork/lnd/contractcourt"
	"github.com/lightningnetwork/lnd/sweep"
	"github.com/stretchr/testify/require"
)

type fixtureCoreReader struct {
	tip        chainhash.Hash
	parent     chainhash.Hash
	parentID   chainhash.Hash
	parentRaw  *btcjson.TxRawResult
	parentErr  error
	confirmed  chainhash.Hash
	txID       chainhash.Hash
	bestCalls  int
	changeTip  bool
	raw        *btcjson.TxRawResult
	rawErr     error
	mempool    *btcjson.GetMempoolEntryResult
	mempoolErr error
	txOut      *btcjson.GetTxOutResult
	txOutErr   error
}

func (f *fixtureCoreReader) GetBlockChainInfo() (
	*btcjson.GetBlockChainInfoResult, error) {

	f.bestCalls++
	if f.changeTip && f.bestCalls > 1 {
		f.tip = chainhash.Hash{99}
		return &btcjson.GetBlockChainInfoResult{
			Chain: "regtest", Blocks: 101,
			BestBlockHash: f.tip.String(),
		}, nil
	}
	return &btcjson.GetBlockChainInfoResult{
		Chain: "regtest", Blocks: 100,
		BestBlockHash: f.tip.String(),
	}, nil
}

func (f *fixtureCoreReader) GetBlockHash(height int64) (*chainhash.Hash, error) {
	switch height {
	case 50:
		return &f.parent, nil
	case 70:
		return &f.confirmed, nil
	default:
		return nil, errors.New("unexpected height")
	}
}

func (f *fixtureCoreReader) GetRawTransactionVerbose(
	hash *chainhash.Hash) (*btcjson.TxRawResult, error) {

	if hash != nil && *hash == f.parentID {
		return f.parentRaw, f.parentErr
	}
	if hash == nil || *hash != f.txID {
		return nil, errors.New("unexpected transaction")
	}
	return f.raw, f.rawErr
}

func (f *fixtureCoreReader) GetMempoolEntry(
	hash string) (*btcjson.GetMempoolEntryResult, error) {

	if hash != f.txID.String() {
		return nil, errors.New("unexpected transaction")
	}
	return f.mempool, f.mempoolErr
}

func (f *fixtureCoreReader) GetTxOut(_ *chainhash.Hash, _ uint32,
	_ bool) (*btcjson.GetTxOutResult, error) {

	return f.txOut, f.txOutErr
}

func coreFixture(t *testing.T) (*Evidence, *fixtureCoreReader) {
	t.Helper()
	parentTx := wire.NewMsgTx(2)
	parentTx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{2},
	}})
	parentTx.AddTxOut(&wire.TxOut{Value: 10, PkScript: []byte{0x51}})
	parentTx.AddTxOut(&wire.TxOut{Value: 500, PkScript: []byte{0x51}})
	parentBytes, err := serializeTx(parentTx)
	require.NoError(t, err)
	outpoint := wire.OutPoint{Hash: parentTx.TxHash(), Index: 1}
	tx := coldTestTx(outpoint)
	txID := tx.TxHash()
	serialized, err := serializeTx(tx)
	require.NoError(t, err)
	reader := &fixtureCoreReader{
		tip:      chainhash.Hash{9},
		parent:   chainhash.Hash{5},
		parentID: parentTx.TxHash(),
		parentRaw: &btcjson.TxRawResult{
			Hex:           hex.EncodeToString(parentBytes),
			Txid:          parentTx.TxHash().String(),
			BlockHash:     (chainhash.Hash{5}).String(),
			Confirmations: 51,
		},
		confirmed: chainhash.Hash{7},
		txID:      txID,
		raw: &btcjson.TxRawResult{
			Hex:           hex.EncodeToString(serialized),
			Txid:          txID.String(),
			BlockHash:     (chainhash.Hash{7}).String(),
			Confirmations: 31,
		},
		mempoolErr: btcjson.NewRPCError(
			btcjson.ErrRPCNoTxInfo, "not in mempool",
		),
		txOut: &btcjson.GetTxOutResult{
			BestBlock: (chainhash.Hash{9}).String(),
		},
	}
	evidence := &Evidence{
		Channel: &contractcourt.ColdNurseryPublicationSnapshot{
			Offers: []contractcourt.NurserySweepOffer{{
				OutPoint: outpoint, ConfHeight: 50,
				ConfBlock: chainhash.Hash{5},
			}},
			Prevouts: []contractcourt.ColdOfferPrevout{{
				OutPoint: outpoint, KidAmount: 500,
				DescriptorOutput: wire.TxOut{
					Value: 500, PkScript: []byte{0x51},
				},
			}},
			Intents: []contractcourt.ColdPublishIntent{{
				TxID: txID,
				Record: sweep.PublishIntentRecord{
					Tx: tx.Copy(),
				},
			}},
		},
		Wallet: []wtxmgr.UnminedSnapshot{{TxID: txID, Tx: tx.Copy()}},
	}
	return evidence, reader
}

func TestObserveCoreStableExactBytes(t *testing.T) {
	evidence, reader := coreFixture(t)
	observed, err := ObserveCore(evidence, reader)
	require.NoError(t, err)
	require.Equal(t, reader.tip, observed.TipHash)
	require.Len(t, observed.Offers, 1)
	require.True(t, observed.Offers[0].RecordedBlockOnTip)
	require.True(t, observed.Offers[0].ChainTxOutPresent)
	require.True(t, observed.Offers[0].MempoolTxOutPresent)
	require.True(t, observed.Offers[0].ParentRawAvailable)
	require.True(t, observed.Offers[0].ParentReportedBlockOnTip)
	require.Len(t, observed.Transactions, 1)
	require.True(t, observed.Transactions[0].RawAvailable)
	require.True(t, observed.Transactions[0].ReportedBlockOnTip)
	require.False(t, observed.Transactions[0].MempoolEntryPresent)
	require.Equal(t, 2, reader.bestCalls)
}

func TestObserveCoreRefusesUncertainResponses(t *testing.T) {
	t.Run("recorded block and txout absence", func(t *testing.T) {
		evidence, reader := coreFixture(t)
		reader.parent = chainhash.Hash{6}
		reader.txOut = nil
		observed, err := ObserveCore(evidence, reader)
		require.NoError(t, err)
		require.False(t, observed.Offers[0].RecordedBlockOnTip)
		require.False(t, observed.Offers[0].ChainTxOutPresent)
		require.False(t, observed.Offers[0].MempoolTxOutPresent)
		require.False(t, observed.Offers[0].ParentReportedBlockOnTip)
	})
	t.Run("kid and descriptor mismatch", func(t *testing.T) {
		evidence, reader := coreFixture(t)
		evidence.Channel.Prevouts[0].KidAmount = 499
		observed, err := ObserveCore(evidence, reader)
		require.Nil(t, observed)
		require.ErrorIs(t, err, ErrEvidenceConflict)
	})
	t.Run("Core parent output script mismatch", func(t *testing.T) {
		evidence, reader := coreFixture(t)
		evidence.Channel.Prevouts[0].DescriptorOutput.PkScript =
			[]byte{0x52}
		observed, err := ObserveCore(evidence, reader)
		require.Nil(t, observed)
		require.ErrorIs(t, err, ErrEvidenceConflict)
	})
	t.Run("parent unavailable stays unknown", func(t *testing.T) {
		evidence, reader := coreFixture(t)
		reader.parentRaw = nil
		reader.parentErr = btcjson.NewRPCError(
			btcjson.ErrRPCNoTxInfo, "parent not indexed",
		)
		observed, err := ObserveCore(evidence, reader)
		require.NoError(t, err)
		require.False(t, observed.Offers[0].ParentRawAvailable)
		require.False(t, observed.Offers[0].ParentReportedBlockOnTip)
	})
	t.Run("parent moved from recorded block", func(t *testing.T) {
		evidence, reader := coreFixture(t)
		reader.parentRaw.BlockHash = (chainhash.Hash{6}).String()
		observed, err := ObserveCore(evidence, reader)
		require.NoError(t, err)
		require.True(t, observed.Offers[0].ParentRawAvailable)
		require.False(t, observed.Offers[0].ParentReportedBlockOnTip)
	})
	t.Run("same txid different witness", func(t *testing.T) {
		evidence, reader := coreFixture(t)
		changed := evidence.Wallet[0].Tx.Copy()
		changed.TxIn[0].Witness = wire.TxWitness{{9, 9}}
		serialized, err := serializeTx(changed)
		require.NoError(t, err)
		reader.raw.Hex = hex.EncodeToString(serialized)
		observed, err := ObserveCore(evidence, reader)
		require.Nil(t, observed)
		require.ErrorIs(t, err, ErrEvidenceConflict)
	})
	t.Run("tip changed during reads", func(t *testing.T) {
		evidence, reader := coreFixture(t)
		reader.changeTip = true
		observed, err := ObserveCore(evidence, reader)
		require.Nil(t, observed)
		require.ErrorIs(t, err, ErrEvidenceConflict)
	})
	t.Run("unknown is retained as unknown", func(t *testing.T) {
		evidence, reader := coreFixture(t)
		reader.raw = nil
		reader.rawErr = btcjson.NewRPCError(
			btcjson.ErrRPCNoTxInfo, "not indexed",
		)
		observed, err := ObserveCore(evidence, reader)
		require.NoError(t, err)
		require.False(t, observed.Transactions[0].RawAvailable)
		require.False(t, observed.Transactions[0].MempoolEntryPresent)
		require.Nil(t, observed.Transactions[0].BlockHash)
	})
	t.Run("mempool entry is an observation", func(t *testing.T) {
		evidence, reader := coreFixture(t)
		reader.raw.BlockHash = ""
		reader.raw.Confirmations = 0
		reader.mempoolErr = nil
		reader.mempool = &btcjson.GetMempoolEntryResult{}
		observed, err := ObserveCore(evidence, reader)
		require.NoError(t, err)
		require.True(t,
			observed.Transactions[0].MempoolEntryPresent)
		require.Nil(t, observed.Transactions[0].BlockHash)
	})
	t.Run("mempool result without bytes", func(t *testing.T) {
		evidence, reader := coreFixture(t)
		reader.raw = nil
		reader.rawErr = btcjson.NewRPCError(
			btcjson.ErrRPCNoTxInfo, "not indexed",
		)
		reader.mempoolErr = nil
		reader.mempool = &btcjson.GetMempoolEntryResult{}
		observed, err := ObserveCore(evidence, reader)
		require.Nil(t, observed)
		require.ErrorIs(t, err, ErrEvidenceConflict)
	})
	t.Run("confirmed block without confirmations", func(t *testing.T) {
		evidence, reader := coreFixture(t)
		reader.raw.Confirmations = 0
		observed, err := ObserveCore(evidence, reader)
		require.Nil(t, observed)
		require.ErrorIs(t, err, ErrEvidenceConflict)
	})
	t.Run("confirmations exceed tip", func(t *testing.T) {
		evidence, reader := coreFixture(t)
		reader.raw.Confirmations = 102
		observed, err := ObserveCore(evidence, reader)
		require.Nil(t, observed)
		require.ErrorIs(t, err, ErrEvidenceConflict)
	})
	t.Run("txout names a different tip", func(t *testing.T) {
		evidence, reader := coreFixture(t)
		reader.txOut.BestBlock = (chainhash.Hash{8}).String()
		observed, err := ObserveCore(evidence, reader)
		require.Nil(t, observed)
		require.ErrorIs(t, err, ErrEvidenceConflict)
	})
}
