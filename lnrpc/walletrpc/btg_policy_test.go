//go:build walletrpc
// +build walletrpc

package walletrpc

import (
	"bytes"
	"context"
	"testing"

	"github.com/btcsuite/btcd/btcutil/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
	"github.com/lightningnetwork/lnd/input"
	"github.com/lightningnetwork/lnd/lnrpc/signrpc"
	"github.com/lightningnetwork/lnd/lntypes"
	"github.com/lightningnetwork/lnd/lnwallet"
	"github.com/lightningnetwork/lnd/sweep"
	"github.com/stretchr/testify/require"
)

type taprootOutpointWallet struct {
	lnwallet.WalletController
}

func (taprootOutpointWallet) FetchOutpointInfo(
	*wire.OutPoint) (*lnwallet.Utxo, error) {
	return &lnwallet.Utxo{AddressType: lnwallet.TaprootPubkey}, nil
}

func TestCandidateRejectsPSBTRPCs(t *testing.T) {
	server := &WalletKit{}
	ctx := context.Background()

	_, err := server.FundPsbt(ctx, &FundPsbtRequest{})
	require.ErrorContains(t, err, "PSBT funding is not enabled")

	_, err = server.SignPsbt(ctx, &SignPsbtRequest{})
	require.ErrorContains(t, err, "PSBT signing is not enabled")

	_, err = server.FinalizePsbt(ctx, &FinalizePsbtRequest{})
	require.ErrorContains(t, err, "PSBT finalization is not enabled")
}

func TestCandidateRejectsTaprootWalletRPCs(t *testing.T) {
	server := &WalletKit{}
	ctx := context.Background()

	_, err := server.NextAddr(ctx, &AddrRequest{
		Type: AddressType_TAPROOT_PUBKEY,
	})
	require.ErrorContains(t, err, "Taproot wallet addresses are not enabled")

	_, err = server.ImportTapscript(ctx, &ImportTapscriptRequest{})
	require.ErrorContains(t, err, "Taproot wallet imports are not enabled")
}

func TestCandidateSendOutputsRejectsTaprootBeforeWallet(t *testing.T) {
	server := &WalletKit{cfg: &Config{
		ChainParams: &chaincfg.BTGRegressionNetParams,
		// A nil wallet proves the recipient gate runs before balance lookup.
	}}
	taprootScript, err := txscript.NewScriptBuilder().AddOp(txscript.OP_1).
		AddData(make([]byte, 32)).Script()
	require.NoError(t, err)

	_, err = server.SendOutputs(context.Background(), &SendOutputsRequest{
		SatPerKw: 1_000,
		Outputs: []*signrpc.TxOut{{
			Value:    100_000,
			PkScript: taprootScript,
		}},
	})
	require.ErrorContains(t, err, "witness-v1")
}

func TestCandidateImportAccountRequiresExplicitNonTaprootScope(t *testing.T) {
	server := &WalletKit{}
	master, err := hdkeychain.NewMaster(
		bytes.Repeat([]byte{7}, 32), &chaincfg.RegressionNetParams,
	)
	require.NoError(t, err)
	accountPubKey, err := master.Neuter()
	require.NoError(t, err)

	_, err = server.ImportAccount(context.Background(), &ImportAccountRequest{
		ExtendedPublicKey: accountPubKey.String(),
		AddressType:       AddressType_UNKNOWN,
	})
	require.ErrorContains(t, err, "address type must be specified")

	_, err = server.ImportAccount(context.Background(), &ImportAccountRequest{
		ExtendedPublicKey: accountPubKey.String(),
		AddressType:       AddressType_TAPROOT_PUBKEY,
	})
	require.ErrorContains(t, err, "Taproot wallet imports are not enabled")
}

func TestCandidateRejectsXCreateAccountRegardlessOfAcknowledgement(t *testing.T) {
	server := &WalletKit{}
	for _, addressType := range []AddressType{
		AddressType_UNKNOWN, AddressType_TAPROOT_PUBKEY,
	} {
		_, err := server.XCreateAccount(
			context.Background(), &XCreateAccountRequest{
				Name:              "recovery-unsafe",
				AddressType:       addressType,
				IKnowWhatIAmDoing: true,
			},
		)
		require.ErrorContains(t, err, "named wallet accounts are not enabled")
	}
}

func TestCandidateTaprootSweepStopsBeforeSweeper(t *testing.T) {
	server := &WalletKit{cfg: &Config{
		Wallet: &taprootOutpointWallet{},
		// A nil sweeper proves the policy rejection happens before the
		// SweepInput call; reaching that call would panic.
	}}
	err := server.sweepNewInput(
		&wire.OutPoint{}, 1, sweep.Params{},
	)
	require.ErrorContains(t, err, "Taproot wallet sweeps are not enabled")
	require.True(t, isTaprootSweepWitness(input.TaprootPubKeySpend))
	require.True(t, isTaprootSweepWitness(input.TaprootLocalCommitSpend))
	require.False(t, isTaprootSweepWitness(input.WitnessKeyHash))
	customWitness := customTaprootWitnessForTest{}
	require.NotPanics(t, func() {
		require.False(t, isTaprootSweepWitness(customWitness))
	})
	require.ErrorContains(t, validateCandidateForceCloseSweeps(
		[]*sweep.PendingInputResponse{{
			WitnessType: input.TaprootAnchorSweepSpend,
		}},
	), "Taproot wallet sweeps are not enabled")
	require.NoError(t, validateCandidateForceCloseSweeps(
		[]*sweep.PendingInputResponse{{
			WitnessType: input.CommitmentAnchor,
		}},
	))
}

type customTaprootWitnessForTest struct{}

func (customTaprootWitnessForTest) String() string { return "custom" }

func (customTaprootWitnessForTest) WitnessGenerator(
	input.Signer, *input.SignDescriptor,
) input.WitnessGenerator {
	return nil
}

func (customTaprootWitnessForTest) SizeUpperBound() (lntypes.WeightUnit,
	bool, error) {
	return 0, false, nil
}

func (customTaprootWitnessForTest) AddWeightEstimation(
	*input.TxWeightEstimator,
) error {
	return nil
}
