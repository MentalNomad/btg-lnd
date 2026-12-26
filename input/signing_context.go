package input

import (
	"fmt"

	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
)

// SigningContext selects the transaction signature rules for one configured
// chain. Its zero value retains Bitcoin behavior. The ForkID bit is copied
// from chain parameters at construction; it is never inferred from a
// signature hash type or transaction.
type SigningContext struct {
	useBTGForkID bool
}

// SigningContextProvider is optionally implemented by signers whose digest
// regime is bound to their configured backend. Channel construction uses it
// to reject a runtime-context mismatch when the signer can expose that fact.
type SigningContextProvider interface {
	SigningContext() SigningContext
}

// NewSigningContext snapshots the candidate signature regime from the
// configured chain parameters. BTGActivationHeight is a network identity
// marker here, not a spending-height check.
func NewSigningContext(params *chaincfg.Params) SigningContext {
	return SigningContext{
		useBTGForkID: params != nil && params.BTGActivationHeight != nil,
	}
}

// IsBTG reports whether this context uses BTG's explicit ForkID digest.
func (c SigningContext) IsBTG() bool { return c.useBTGForkID }

// ScriptFlags returns the caller's existing flags with the BTG ForkID
// verification opt-in added when this context is configured for BTG.
func (c SigningContext) ScriptFlags(flags txscript.ScriptFlags) txscript.ScriptFlags {
	if c.useBTGForkID {
		return flags | txscript.ScriptVerifyForkID
	}
	return flags
}

// EffectiveHashType validates and returns the signature hash type to put in
// an on-chain SegWit-v0 witness. Candidate descriptors may contain logical
// ALL or an already-effective ALL|ForkID value, making conversion idempotent.
func (c SigningContext) EffectiveHashType(hashType txscript.SigHashType) (
	txscript.SigHashType, error) {
	if !c.useBTGForkID {
		return hashType, nil
	}

	const forkIDAll = txscript.SigHashAll | txscript.SigHashForkID
	if hashType != txscript.SigHashAll && hashType != forkIDAll {
		return 0, fmt.Errorf("BTG signing only supports SIGHASH_ALL " +
			"with optional explicit ForkID")
	}

	return forkIDAll, nil
}

// CalcWitnessSigHash computes a SegWit-v0 digest using the selected chain
// context. The Bitcoin zero value keeps the generic Bitcoin digest API.
func (c SigningContext) CalcWitnessSigHash(script []byte,
	hashes *txscript.TxSigHashes, hashType txscript.SigHashType,
	tx *wire.MsgTx, inputIndex int, amount int64) ([]byte, error) {
	effectiveType, err := c.EffectiveHashType(hashType)
	if err != nil {
		return nil, err
	}
	if c.useBTGForkID {
		return txscript.CalcWitnessSigHashForkID(
			script, hashes, effectiveType, tx, inputIndex, amount,
		)
	}

	return txscript.CalcWitnessSigHash(
		script, hashes, effectiveType, tx, inputIndex, amount,
	)
}
