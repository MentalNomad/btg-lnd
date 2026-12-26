package btcwallet

import (
	"crypto/sha256"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
	base "github.com/btcsuite/btcwallet/wallet"
	"github.com/lightningnetwork/lnd/input"
	"github.com/stretchr/testify/require"
)

func btgSigningTestContext() input.SigningContext {
	height := uint32(1)
	params := chaincfg.RegressionNetParams
	params.BTGActivationHeight = &height
	return input.NewSigningContext(&params)
}

func btgSigningTestParams() *chaincfg.Params {
	height := uint32(1)
	params := chaincfg.RegressionNetParams
	params.BTGActivationHeight = &height
	return &params
}

func btgTestKey() *btcec.PrivateKey {
	key, _ := btcec.PrivKeyFromBytes([]byte{
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
		0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
		0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
	})
	return key
}

func btgP2WPKHOutput(key *btcec.PrivateKey, amount int64) *wire.TxOut {
	program := btcutil.Hash160(key.PubKey().SerializeCompressed())
	pkScript, _ := txscript.NewScriptBuilder().AddOp(txscript.OP_0).
		AddData(program).Script()
	return wire.NewTxOut(amount, pkScript)
}

func btgSigningTestTx(output *wire.TxOut) *wire.MsgTx {
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{
		PreviousOutPoint: wire.OutPoint{Index: 7},
		Sequence:         0xfffffffd,
	})
	tx.AddTxOut(wire.NewTxOut(output.Value-1, []byte{txscript.OP_TRUE}))
	return tx
}

func btgP2WPKHDesc(tx *wire.MsgTx, output *wire.TxOut,
	hashes *txscript.TxSigHashes) *input.SignDescriptor {
	return &input.SignDescriptor{
		SignMethod:    input.WitnessV0SignMethod,
		Output:        output,
		WitnessScript: output.PkScript,
		HashType:      txscript.SigHashAll,
		SigHashes:     hashes,
		InputIndex:    0,
	}
}

func verifyBTGCandidateSig(t *testing.T, context input.SigningContext,
	tx *wire.MsgTx, desc *input.SignDescriptor, scriptCode []byte,
	key *btcec.PublicKey, sig input.Signature) {
	t.Helper()
	digest, err := context.CalcWitnessSigHash(
		scriptCode, desc.SigHashes, txscript.SigHashAll,
		tx, desc.InputIndex, desc.Output.Value,
	)
	require.NoError(t, err)
	require.True(t, sig.Verify(digest, key))
}

type recordingBaseWallet struct {
	base.Interface
	params       *chaincfg.Params
	key          *btcec.PrivateKey
	computeCalls int
	lastHashType txscript.SigHashType
	witness      wire.TxWitness
}

func (w *recordingBaseWallet) ChainParams() *chaincfg.Params {
	return w.params
}

func (w *recordingBaseWallet) PrivKeyForAddress(
	_ btcutil.Address) (*btcec.PrivateKey, error) {
	return w.key, nil
}

func (w *recordingBaseWallet) ComputeInputScript(_ *wire.MsgTx,
	_ *wire.TxOut, _ int, _ *txscript.TxSigHashes,
	hashType txscript.SigHashType, _ base.PrivKeyTweaker) (wire.TxWitness,
	[]byte, error) {
	w.computeCalls++
	w.lastHashType = hashType
	return w.witness, nil, nil
}

func TestCandidateExportedSignOutputRawUsesForkID(t *testing.T) {
	params := btgSigningTestParams()
	context := input.NewSigningContext(params)
	key := btgTestKey()
	output := btgP2WPKHOutput(key, 20_000)
	tx := btgSigningTestTx(output)
	hashes := txscript.NewTxSigHashes(
		tx, txscript.NewCannedPrevOutputFetcher(output.PkScript, output.Value),
	)
	desc := btgP2WPKHDesc(tx, output, hashes)
	desc.KeyDesc.PubKey = key.PubKey()
	desc.HashType = txscript.SigHashAll | txscript.SigHashForkID
	baseWallet := &recordingBaseWallet{params: params, key: key}
	wallet := &BtcWallet{
		wallet: baseWallet, netParams: params, signingContext: context,
	}

	sig, err := wallet.SignOutputRaw(tx, desc)
	require.NoError(t, err)
	scriptCode, _, err := candidateWitnessScriptCode(desc)
	require.NoError(t, err)
	verifyBTGCandidateSig(t, context, tx, desc, scriptCode, key.PubKey(), sig)
}

func TestCandidateComputeInputScriptValidatesBeforeDelegation(t *testing.T) {
	params := btgSigningTestParams()
	context := input.NewSigningContext(params)
	key := btgTestKey()
	output := btgP2WPKHOutput(key, 15_000)
	tx := btgSigningTestTx(output)
	hashes := txscript.NewTxSigHashes(
		tx, txscript.NewCannedPrevOutputFetcher(output.PkScript, output.Value),
	)
	valid := btgP2WPKHDesc(tx, output, hashes)

	for _, hashType := range []txscript.SigHashType{
		txscript.SigHashAll,
		txscript.SigHashAll | txscript.SigHashForkID,
	} {
		recorder := &recordingBaseWallet{
			params: params, witness: wire.TxWitness{{txscript.OP_TRUE}},
		}
		wallet := &BtcWallet{
			wallet: recorder, netParams: params, signingContext: context,
		}
		desc := *valid
		desc.HashType = hashType
		originalHashType := desc.HashType
		_, err := wallet.ComputeInputScript(tx, &desc)
		require.NoError(t, err)
		require.Equal(t, 1, recorder.computeCalls)
		require.Equal(t, txscript.SigHashAll|txscript.SigHashForkID,
			recorder.lastHashType)
		require.Equal(t, originalHashType, desc.HashType,
			"descriptor must not be mutated")
	}

	tests := []struct {
		name string
		edit func(*wire.MsgTx, *input.SignDescriptor)
	}{
		{"nil transaction", func(_ *wire.MsgTx, _ *input.SignDescriptor) {}},
		{"nil output", func(_ *wire.MsgTx, d *input.SignDescriptor) {
			d.Output = nil
		}},
		{"negative index", func(_ *wire.MsgTx, d *input.SignDescriptor) {
			d.InputIndex = -1
		}},
		{"out of range index", func(_ *wire.MsgTx, d *input.SignDescriptor) {
			d.InputIndex = 5
		}},
		{"nil transaction input", func(tx *wire.MsgTx, _ *input.SignDescriptor) {
			tx.TxIn[0] = nil
		}},
		{"negative amount", func(_ *wire.MsgTx, d *input.SignDescriptor) {
			d.Output = wire.NewTxOut(-1, d.Output.PkScript)
		}},
		{"missing cache", func(_ *wire.MsgTx, d *input.SignDescriptor) {
			d.SigHashes = nil
		}},
		{"unsupported method", func(_ *wire.MsgTx, d *input.SignDescriptor) {
			d.SignMethod = input.TaprootKeySpendBIP0086SignMethod
		}},
		{"unsupported hash", func(_ *wire.MsgTx, d *input.SignDescriptor) {
			d.HashType = txscript.SigHashNone
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			recorder := &recordingBaseWallet{params: params}
			wallet := &BtcWallet{
				wallet: recorder, netParams: params,
				signingContext: context,
			}
			desc := *valid
			callTx := tx.Copy()
			if test.name == "nil transaction" {
				callTx = nil
			} else {
				test.edit(callTx, &desc)
			}
			_, err := wallet.ComputeInputScript(callTx, &desc)
			require.Error(t, err)
			require.Zero(t, recorder.computeCalls,
				"invalid descriptor must not reach base wallet")
		})
	}

	// Nil backend is a second no-delegation control for malformed descriptors.
	nilBackend := &BtcWallet{netParams: params, signingContext: context}
	badHash := *valid
	badHash.HashType = txscript.SigHashType(0x10041)
	_, err := nilBackend.ComputeInputScript(tx, &badHash)
	require.Error(t, err)
}

func TestSigningContextRejectsBaseWalletRegimeMismatch(t *testing.T) {
	bitcoin := &chaincfg.RegressionNetParams
	btg := btgSigningTestParams()

	require.NoError(t, validateSigningContextParams(bitcoin, bitcoin))
	require.NoError(t, validateSigningContextParams(btg, btg))
	require.Error(t, validateSigningContextParams(btg, bitcoin))
	require.Error(t, validateSigningContextParams(bitcoin, btg))

	key := btgTestKey()
	output := btgP2WPKHOutput(key, 15_000)
	tx := btgSigningTestTx(output)
	hashes := txscript.NewTxSigHashes(
		tx, txscript.NewCannedPrevOutputFetcher(output.PkScript, output.Value),
	)
	desc := btgP2WPKHDesc(tx, output, hashes)
	recorder := &recordingBaseWallet{params: bitcoin}
	wallet := &BtcWallet{
		wallet: recorder, netParams: btg,
		signingContext: input.NewSigningContext(btg),
	}
	_, err := wallet.ComputeInputScript(tx, desc)
	require.ErrorContains(t, err, "contexts do not match")
	require.Zero(t, recorder.computeCalls)

	// A stale context snapshot cannot send a Bitcoin hash type to a BTG wallet.
	recorder = &recordingBaseWallet{params: btg}
	wallet = &BtcWallet{
		wallet: recorder, netParams: bitcoin,
		signingContext: input.NewSigningContext(btg),
	}
	_, err = wallet.ComputeInputScript(tx, desc)
	require.Error(t, err)
	require.Zero(t, recorder.computeCalls)

	// Matched Bitcoin retains its original ALL type and delegation behavior.
	recorder = &recordingBaseWallet{
		params: bitcoin, witness: wire.TxWitness{{txscript.OP_TRUE}},
	}
	wallet = &BtcWallet{
		wallet: recorder, netParams: bitcoin,
		signingContext: input.SigningContext{},
	}
	bitcoinDesc := btgP2WPKHDesc(tx, output, hashes)
	_, err = wallet.ComputeInputScript(tx, bitcoinDesc)
	require.NoError(t, err)
	require.Equal(t, txscript.SigHashAll, recorder.lastHashType)
	require.Equal(t, 1, recorder.computeCalls)
}

func TestCandidateSigningContextSignsV0WithBTGForkID(t *testing.T) {
	context := btgSigningTestContext()
	key := btgTestKey()
	output := btgP2WPKHOutput(key, 25_000)
	tx := btgSigningTestTx(output)
	fetcher := txscript.NewCannedPrevOutputFetcher(output.PkScript, output.Value)
	hashes := txscript.NewTxSigHashes(tx, fetcher)
	desc := btgP2WPKHDesc(tx, output, hashes)
	scriptCode, program, err := candidateWitnessScriptCode(desc)
	require.NoError(t, err)

	sig, err := signCandidateWitnessV0(
		context, txscript.SigHashAll|txscript.SigHashForkID,
		tx, desc, scriptCode, program, key,
	)
	require.NoError(t, err)
	verifyBTGCandidateSig(t, context, tx, desc, scriptCode, key.PubKey(), sig)

	// The same signature must not verify under the Bitcoin BIP143 digest,
	// even though the eventual witness suffix is 0x41.
	bitcoinDigest, err := txscript.CalcWitnessSigHash(
		scriptCode, hashes, txscript.SigHashAll|txscript.SigHashForkID,
		tx, 0, output.Value,
	)
	require.NoError(t, err)
	require.False(t, sig.Verify(bitcoinDigest, key.PubKey()))

	wrongAmountDigest, err := context.CalcWitnessSigHash(
		scriptCode, hashes, txscript.SigHashAll, tx, 0, output.Value+1,
	)
	require.NoError(t, err)
	require.False(t, sig.Verify(wrongAmountDigest, key.PubKey()))

	changedTx := tx.Copy()
	changedTx.TxOut[0].Value++
	changedHashes := txscript.NewTxSigHashes(changedTx, fetcher)
	changedDigest, err := context.CalcWitnessSigHash(
		scriptCode, changedHashes, txscript.SigHashAll,
		changedTx, 0, output.Value,
	)
	require.NoError(t, err)
	require.False(t, sig.Verify(changedDigest, key.PubKey()))
}

func TestCandidateSigningContextUsesPerInputAmountWithSharedCache(t *testing.T) {
	context := btgSigningTestContext()
	keyA := btgTestKey()
	keyBBytes := make([]byte, 32)
	keyBBytes[31] = 0x22
	keyB, _ := btcec.PrivKeyFromBytes(keyBBytes)
	outputA := btgP2WPKHOutput(keyA, 25_000)
	redeemB := btgP2WPKHOutput(keyB, 31_000).PkScript
	p2shB, err := txscript.NewScriptBuilder().AddOp(txscript.OP_HASH160).
		AddData(btcutil.Hash160(redeemB)).AddOp(txscript.OP_EQUAL).Script()
	require.NoError(t, err)
	outputB := wire.NewTxOut(31_000, p2shB)
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{Index: 3}})
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{Index: 9}})
	tx.AddTxOut(wire.NewTxOut(40_000, []byte{txscript.OP_TRUE}))
	prevOuts := txscript.NewMultiPrevOutFetcher(nil)
	prevOuts.AddPrevOut(tx.TxIn[0].PreviousOutPoint, outputA)
	prevOuts.AddPrevOut(tx.TxIn[1].PreviousOutPoint, outputB)
	hashes := txscript.NewTxSigHashes(tx, prevOuts)
	first := btgP2WPKHDesc(tx, outputA, hashes)
	second := &input.SignDescriptor{
		SignMethod:    input.WitnessV0SignMethod,
		Output:        outputB,
		WitnessScript: redeemB,
		HashType:      txscript.SigHashAll,
		SigHashes:     hashes,
		InputIndex:    1,
	}

	scriptCodeA, programA, err := candidateWitnessScriptCode(first)
	require.NoError(t, err)
	firstSig, err := signCandidateWitnessV0(
		context, txscript.SigHashAll, tx, first, scriptCodeA, programA, keyA,
	)
	require.NoError(t, err)
	scriptCodeB, programB, err := candidateWitnessScriptCode(second)
	require.NoError(t, err)
	secondSig, err := signCandidateWitnessV0(
		context, txscript.SigHashAll, tx, second,
		scriptCodeB, programB, keyB,
	)
	require.NoError(t, err)

	verifyBTGCandidateSig(
		t, context, tx, first, scriptCodeA, keyA.PubKey(), firstSig,
	)
	verifyBTGCandidateSig(
		t, context, tx, second, scriptCodeB, keyB.PubKey(), secondSig,
	)
	firstDigest, err := context.CalcWitnessSigHash(
		scriptCodeA, hashes, txscript.SigHashAll, tx, 0, first.Output.Value,
	)
	require.NoError(t, err)
	secondDigest, err := context.CalcWitnessSigHash(
		scriptCodeB, hashes, txscript.SigHashAll, tx, 1, second.Output.Value,
	)
	require.NoError(t, err)
	require.False(t, firstSig.Verify(secondDigest, keyA.PubKey()))
	require.False(t, secondSig.Verify(firstDigest, keyB.PubKey()))
}

func TestCandidateSigningContextValidatesTweaksAndScriptCommitments(t *testing.T) {
	context := btgSigningTestContext()
	baseKey := btgTestKey()
	tweak := make([]byte, 32)
	tweak[31] = 3
	tweakedKey := input.TweakPrivKey(baseKey, tweak)
	output := btgP2WPKHOutput(tweakedKey, 50_000)
	tx := btgSigningTestTx(output)
	hashes := txscript.NewTxSigHashes(tx,
		txscript.NewCannedPrevOutputFetcher(output.PkScript, output.Value))
	desc := btgP2WPKHDesc(tx, output, hashes)
	desc.SingleTweak = tweak
	scriptCode, program, err := candidateWitnessScriptCode(desc)
	require.NoError(t, err)
	sig, err := signCandidateWitnessV0(
		context, txscript.SigHashAll, tx, desc, scriptCode, program, baseKey,
	)
	require.NoError(t, err)
	verifyBTGCandidateSig(
		t, context, tx, desc, scriptCode, tweakedKey.PubKey(), sig,
	)

	// Nested P2WPKH uses a P2SH commitment to the same v0 witness program.
	nestedKey := btgTestKey()
	nestedRedeem := btgP2WPKHOutput(nestedKey, output.Value).PkScript
	nestedPkScript, err := txscript.NewScriptBuilder().
		AddOp(txscript.OP_HASH160).
		AddData(btcutil.Hash160(nestedRedeem)).
		AddOp(txscript.OP_EQUAL).Script()
	require.NoError(t, err)
	nestedOutput := wire.NewTxOut(output.Value, nestedPkScript)
	nestedDesc := &input.SignDescriptor{
		SignMethod:    input.WitnessV0SignMethod,
		Output:        nestedOutput,
		WitnessScript: nestedRedeem,
		HashType:      txscript.SigHashAll,
		SigHashes:     hashes,
		InputIndex:    0,
	}
	nestedCode, nestedProgram, err := candidateWitnessScriptCode(nestedDesc)
	require.NoError(t, err)
	nestedSig, err := signCandidateWitnessV0(
		context, txscript.SigHashAll, tx, nestedDesc,
		nestedCode, nestedProgram, nestedKey,
	)
	require.NoError(t, err)
	verifyBTGCandidateSig(
		t, context, tx, nestedDesc, nestedCode, nestedKey.PubKey(), nestedSig,
	)

	wrongKeyBytes := make([]byte, 32)
	wrongKeyBytes[31] = 0x21
	wrongKey, _ := btcec.PrivKeyFromBytes(wrongKeyBytes)
	wrongOutput := btgP2WPKHOutput(wrongKey, output.Value)
	wrongDesc := btgP2WPKHDesc(tx, wrongOutput, hashes)
	wrongScript, wrongProgram, err := candidateWitnessScriptCode(wrongDesc)
	require.NoError(t, err)
	_, err = signCandidateWitnessV0(
		context, txscript.SigHashAll, tx, wrongDesc,
		wrongScript, wrongProgram, baseKey,
	)
	require.ErrorContains(t, err, "key does not match")

	wrongCommitment := *desc
	wrongCommitment.WitnessScript = []byte{txscript.OP_TRUE}
	_, _, err = candidateWitnessScriptCode(&wrongCommitment)
	require.ErrorContains(t, err, "descriptor program")

	wrongNestedCommitment := *nestedDesc
	wrongNestedCommitment.Output = wire.NewTxOut(
		nestedOutput.Value, []byte{
			txscript.OP_HASH160, txscript.OP_DATA_20,
			0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
			0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
			txscript.OP_EQUAL,
		},
	)
	_, _, err = candidateWitnessScriptCode(&wrongNestedCommitment)
	require.ErrorContains(t, err, "does not match P2SH")

	witnessScript, err := txscript.NewScriptBuilder().
		AddData(baseKey.PubKey().SerializeCompressed()).
		AddOp(txscript.OP_CHECKSIG).Script()
	require.NoError(t, err)
	witnessHash := sha256.Sum256(witnessScript)
	p2wsh, err := txscript.NewScriptBuilder().AddOp(txscript.OP_0).
		AddData(witnessHash[:]).Script()
	require.NoError(t, err)
	p2wshOutput := wire.NewTxOut(output.Value, p2wsh)
	p2wshDesc := &input.SignDescriptor{
		SignMethod:    input.WitnessV0SignMethod,
		Output:        p2wshOutput,
		WitnessScript: witnessScript,
		HashType:      txscript.SigHashAll,
		SigHashes:     hashes,
		InputIndex:    0,
	}
	p2wshCode, _, err := candidateWitnessScriptCode(p2wshDesc)
	require.NoError(t, err)
	p2wshSig, err := signCandidateWitnessV0(
		context, txscript.SigHashAll, tx, p2wshDesc, p2wshCode, nil, baseKey,
	)
	require.NoError(t, err)
	verifyBTGCandidateSig(
		t, context, tx, p2wshDesc, p2wshCode, baseKey.PubKey(), p2wshSig,
	)

	badP2WSH := *p2wshDesc
	badP2WSH.WitnessScript = []byte{txscript.OP_TRUE}
	_, _, err = candidateWitnessScriptCode(&badP2WSH)
	require.ErrorContains(t, err, "descriptor script")
}

func TestCandidateSigningContextRejectsUnsupportedDescriptorBeforeKeyLookup(t *testing.T) {
	context := btgSigningTestContext()
	key := btgTestKey()
	output := btgP2WPKHOutput(key, 10_000)
	tx := btgSigningTestTx(output)
	hashes := txscript.NewTxSigHashes(tx,
		txscript.NewCannedPrevOutputFetcher(output.PkScript, output.Value))
	valid := btgP2WPKHDesc(tx, output, hashes)

	tests := []struct {
		name string
		edit func(*input.SignDescriptor)
	}{
		{"default hash", func(d *input.SignDescriptor) {
			d.HashType = txscript.SigHashDefault
		}},
		{"none", func(d *input.SignDescriptor) {
			d.HashType = txscript.SigHashNone
		}},
		{"anyone can pay", func(d *input.SignDescriptor) {
			d.HashType = txscript.SigHashAll | txscript.SigHashAnyOneCanPay
		}},
		{"high hash bits", func(d *input.SignDescriptor) {
			d.HashType = txscript.SigHashType(0x10041)
		}},
		{"taproot method", func(d *input.SignDescriptor) {
			d.SignMethod = input.TaprootKeySpendBIP0086SignMethod
		}},
		{"taproot output", func(d *input.SignDescriptor) {
			d.Output = wire.NewTxOut(10_000, append(
				[]byte{txscript.OP_1, txscript.OP_DATA_32}, make([]byte, 32)...,
			))
		}},
		{"bad index", func(d *input.SignDescriptor) { d.InputIndex = 3 }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			desc := *valid
			test.edit(&desc)
			wallet := &BtcWallet{signingContext: context}
			_, err := wallet.signOutputRawBTG(tx, &desc)
			require.Error(t, err)
		})
	}
}
