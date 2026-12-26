package btcwallet

import (
	"errors"
	"testing"

	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
	"github.com/btcsuite/btcwallet/waddrmgr"
	base "github.com/btcsuite/btcwallet/wallet"
	"github.com/btcsuite/btcwallet/wallet/txauthor"
	"github.com/lightningnetwork/lnd/fn/v2"
	"github.com/lightningnetwork/lnd/lnwallet"
	"github.com/lightningnetwork/lnd/lnwallet/chainfee"
	"github.com/stretchr/testify/require"
)

type managerStateWallet struct {
	base.Interface
	manager *waddrmgr.Manager
}

func (w managerStateWallet) AddrManager() *waddrmgr.Manager {
	return w.manager
}

func TestCandidateWalletWatchOnlyStateFailsClosed(t *testing.T) {
	t.Parallel()

	wallet := &BtcWallet{wallet: managerStateWallet{}}
	require.True(t, wallet.isWatchOnlyWallet())
}

func TestCandidateSpendFilterAllowsV0AndRejectsTaproot(t *testing.T) {
	t.Parallel()

	p2wpkh, err := txscript.NewScriptBuilder().AddOp(txscript.OP_0).
		AddData(make([]byte, 20)).Script()
	require.NoError(t, err)
	p2wsh, err := txscript.NewScriptBuilder().AddOp(txscript.OP_0).
		AddData(make([]byte, 32)).Script()
	require.NoError(t, err)
	nestedV0, err := txscript.NewScriptBuilder().AddOp(
		txscript.OP_HASH160,
	).AddData(make([]byte, 20)).AddOp(txscript.OP_EQUAL).Script()
	require.NoError(t, err)
	p2tr, err := txscript.NewScriptBuilder().AddOp(txscript.OP_1).
		AddData(make([]byte, 32)).Script()
	require.NoError(t, err)

	require.True(t, isCandidateSegwitV0Input(p2wpkh))
	require.True(t, isCandidateSegwitV0Input(p2wsh))
	require.True(t, isCandidateSegwitV0Input(nestedV0))
	require.False(t, isCandidateSegwitV0Input(p2tr))

	require.Equal(t, lnwallet.WitnessPubKey,
		candidateWitnessAddressType(p2wpkh, true))
	require.Equal(t, lnwallet.NestedWitnessPubKey,
		candidateWitnessAddressType(nestedV0, true))
	require.Equal(t, lnwallet.UnknownAddressType,
		candidateWitnessAddressType(p2tr, true))
	require.Equal(t, lnwallet.TaprootPubkey,
		candidateWitnessAddressType(p2tr, false))
}

type recipientPolicyWallet struct {
	base.Interface
	createSimpleTxCalls int
}

func (w *recipientPolicyWallet) CreateSimpleTx(
	_ *waddrmgr.KeyScope, _ uint32, _ []*wire.TxOut, _ int32,
	_ btcutil.Amount, _ base.CoinSelectionStrategy, _ bool,
	_ ...base.TxCreateOption,
) (*txauthor.AuthoredTx, error) {
	w.createSimpleTxCalls++
	return nil, errors.New("wallet backend reached")
}

func TestCandidateRecipientWalletBoundaries(t *testing.T) {
	t.Parallel()

	v0Script, err := txscript.NewScriptBuilder().AddOp(txscript.OP_0).
		AddData(make([]byte, 20)).Script()
	require.NoError(t, err)
	v1Script, err := txscript.NewScriptBuilder().AddOp(txscript.OP_1).
		AddData(make([]byte, 32)).Script()
	require.NoError(t, err)
	v2Script, err := txscript.NewScriptBuilder().AddOp(txscript.OP_2).
		AddData(make([]byte, 32)).Script()
	require.NoError(t, err)

	tests := []struct {
		name         string
		params       *chaincfg.Params
		pkScript     []byte
		wantRejected bool
	}{
		{
			name:         "BTG rejects Taproot in CreateSimpleTx",
			params:       &chaincfg.BTGRegressionNetParams,
			pkScript:     v1Script,
			wantRejected: true,
		},
		{
			name:         "BTG rejects future witness in SendOutputs",
			params:       &chaincfg.BTGRegressionNetParams,
			pkScript:     v2Script,
			wantRejected: true,
		},
		{
			name:         "BTG allows witness v0 through CreateSimpleTx",
			params:       &chaincfg.BTGRegressionNetParams,
			pkScript:     v0Script,
			wantRejected: false,
		},
		{
			name:         "Bitcoin Taproot default remains unchanged",
			params:       &chaincfg.RegressionNetParams,
			pkScript:     v1Script,
			wantRejected: false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			backend := &recipientPolicyWallet{}
			wallet := &BtcWallet{
				wallet:    backend,
				netParams: test.params,
			}
			outputs := []*wire.TxOut{{
				Value:    100_000,
				PkScript: test.pkScript,
			}}

			_, err := wallet.CreateSimpleTx(
				fn.NewSet[wire.OutPoint](), outputs,
				chainfee.SatPerKWeight(1), 0,
				nil, false,
			)
			if test.wantRejected {
				require.ErrorContains(t, err, "witness-v")
				require.Zero(t, backend.createSimpleTxCalls,
					"rejected output must not reach the wallet backend")
				return
			}

			require.EqualError(t, err, "wallet backend reached")
			require.Equal(t, 1, backend.createSimpleTxCalls,
				"supported output must reach the wallet backend")
		})
	}

	// The broadcast-capable wrapper must enforce the same gate before asking
	// btcwallet to construct any transaction.
	backend := &recipientPolicyWallet{}
	wallet := &BtcWallet{
		wallet:    backend,
		netParams: &chaincfg.BTGRegressionNetParams,
	}
	_, err = wallet.SendOutputs(
		fn.NewSet[wire.OutPoint](), []*wire.TxOut{{
			Value:    100_000,
			PkScript: v1Script,
		}}, chainfee.SatPerKWeight(1), 0, "test",
		nil,
	)
	require.ErrorContains(t, err, "witness-v1")
	require.Zero(t, backend.createSimpleTxCalls,
		"rejected SendOutputs recipient must not reach the wallet backend")
}
