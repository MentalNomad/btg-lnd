package input

import (
	"testing"

	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
	"github.com/stretchr/testify/require"
)

func TestSigningContextEffectiveHashType(t *testing.T) {
	var bitcoin SigningContext
	activationHeight := uint32(1)
	btg := NewSigningContext(&chaincfg.Params{
		BTGActivationHeight: &activationHeight,
	})

	require.False(t, bitcoin.IsBTG())
	require.True(t, btg.IsBTG())
	require.Equal(t, txscript.StandardVerifyFlags,
		bitcoin.ScriptFlags(txscript.StandardVerifyFlags))
	require.Equal(t, txscript.StandardVerifyFlags|txscript.ScriptVerifyForkID,
		btg.ScriptFlags(txscript.StandardVerifyFlags))

	bitcoinTypes := []txscript.SigHashType{
		txscript.SigHashDefault,
		txscript.SigHashAll,
		txscript.SigHashNone,
		txscript.SigHashSingle | txscript.SigHashAnyOneCanPay,
		txscript.SigHashType(0x10041),
	}
	for _, hashType := range bitcoinTypes {
		got, err := bitcoin.EffectiveHashType(hashType)
		require.NoError(t, err)
		require.Equal(t, hashType, got)
	}

	for _, hashType := range []txscript.SigHashType{
		txscript.SigHashAll,
		txscript.SigHashAll | txscript.SigHashForkID,
	} {
		got, err := btg.EffectiveHashType(hashType)
		require.NoError(t, err)
		require.Equal(t, txscript.SigHashAll|txscript.SigHashForkID, got)
	}

	for _, hashType := range []txscript.SigHashType{
		txscript.SigHashDefault,
		txscript.SigHashNone,
		txscript.SigHashSingle,
		txscript.SigHashAll | txscript.SigHashAnyOneCanPay,
		txscript.SigHashType(0x10041),
		txscript.SigHashType(0x81),
	} {
		_, err := btg.EffectiveHashType(hashType)
		require.Error(t, err, "hash type %#x", hashType)
	}
}

func TestSigningContextUsesExplicitForkIDDigest(t *testing.T) {
	activationHeight := uint32(1)
	context := NewSigningContext(&chaincfg.Params{
		BTGActivationHeight: &activationHeight,
	})
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{Index: 1}})
	tx.AddTxOut(&wire.TxOut{Value: 1, PkScript: []byte{txscript.OP_TRUE}})
	fetcher := txscript.NewCannedPrevOutputFetcher([]byte{txscript.OP_TRUE}, 10)
	hashes := txscript.NewTxSigHashes(tx, fetcher)
	scriptCode := []byte{txscript.OP_TRUE}

	btgDigest, err := context.CalcWitnessSigHash(
		scriptCode, hashes, txscript.SigHashAll, tx, 0, 10,
	)
	require.NoError(t, err)
	bitcoinDigest, err := txscript.CalcWitnessSigHash(
		scriptCode, hashes, txscript.SigHashAll, tx, 0, 10,
	)
	require.NoError(t, err)
	bitcoinContextDigest, err := (SigningContext{}).CalcWitnessSigHash(
		scriptCode, hashes, txscript.SigHashAll, tx, 0, 10,
	)
	require.NoError(t, err)
	require.Equal(t, bitcoinDigest, bitcoinContextDigest)
	require.NotEqual(t, bitcoinDigest, btgDigest)
}
