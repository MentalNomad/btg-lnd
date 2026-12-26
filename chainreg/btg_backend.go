package chainreg

import (
	"fmt"

	"github.com/btcsuite/btcd/btcjson"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/rpcclient"
)

// checkBackendSupport selects capabilities from configured chain context.
// A shared genesis or a missing Taproot deployment never selects BTG mode.
func checkBackendSupport(client *rpcclient.Client, params *chaincfg.Params) error {
	if params == nil || params.BTGActivationHeight == nil {
		if !backendSupportsTaproot(client) {
			return fmt.Errorf("node backend does not support taproot")
		}

		return nil
	}

	info, err := client.GetBlockChainInfo()
	if err != nil {
		return fmt.Errorf("BTG backend capabilities: %w", err)
	}

	return validateBTGBackendInfo(info, params)
}

// validateBTGBackendInfo checks the pinned Core21 unified deployment response.
// Product/version/genesis validation is also performed by BitcoindConn before
// this boundary. This check does not enable a public network or Taproot.
func validateBTGBackendInfo(info *btcjson.GetBlockChainInfoResult,
	params *chaincfg.Params) error {

	if params == nil || params.BTGActivationHeight == nil || info == nil {
		return fmt.Errorf("BTG backend capabilities require explicit chain context and chain info")
	}
	if info.Chain != params.Name {
		return fmt.Errorf("BTG backend chain %q differs from configured %q",
			info.Chain, params.Name)
	}
	if info.Blocks < 0 || uint32(info.Blocks) < *params.BTGActivationHeight {
		return fmt.Errorf("BTG backend height %d precedes activation %d",
			info.Blocks, *params.BTGActivationHeight)
	}
	if info.UnifiedSoftForks == nil {
		return fmt.Errorf("BTG backend is missing unified deployment information")
	}
	for _, name := range []string{"csv", "segwit"} {
		deployment := info.UnifiedSoftForks.SoftForks[name]
		if deployment == nil || !deployment.Active {
			return fmt.Errorf("BTG backend requires active %s", name)
		}
	}

	return nil
}
