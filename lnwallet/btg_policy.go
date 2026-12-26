package lnwallet

import (
	"fmt"

	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
)

// ValidateBTGCandidateRecipientOutputs rejects witness-v1 and higher recipient
// outputs when operating with the isolated BTG candidate chain parameters.
// Bitcoin chains and all non-witness and witness-v0 outputs retain their
// existing behavior.
func ValidateBTGCandidateRecipientOutputs(params *chaincfg.Params,
	outputs []*wire.TxOut) error {

	if params == nil || params.BTGActivationHeight == nil {
		return nil
	}

	for i, output := range outputs {
		if output == nil || !txscript.IsWitnessProgram(output.PkScript) {
			continue
		}

		version, _, err := txscript.ExtractWitnessProgramInfo(
			output.PkScript,
		)
		if err != nil {
			return fmt.Errorf("invalid witness recipient output %d: %w", i, err)
		}
		if version != 0 {
			return fmt.Errorf("BTG candidate does not support witness-v%d recipient outputs", version)
		}
	}

	return nil
}
