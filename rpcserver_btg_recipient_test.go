package lnd

import (
	"context"
	"testing"

	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/wire"
	"github.com/lightningnetwork/lnd/chainreg"
	"github.com/lightningnetwork/lnd/fn/v2"
	"github.com/lightningnetwork/lnd/lnrpc"
	"github.com/lightningnetwork/lnd/lnwallet/chainfee"
	"github.com/stretchr/testify/require"
)

func TestSendCoinsRejectsTaprootBeforeWalletOrSweeper(t *testing.T) {
	t.Parallel()

	params := chainreg.BTGRegressionNetParams
	address, err := btcutil.NewAddressTaproot(make([]byte, 32), params.Params)
	require.NoError(t, err)

	// The server is intentionally nil. Both regular and SendAll requests must
	// reject the output before consulting the fee estimator, wallet, or sweeper.
	rpc := &rpcServer{cfg: &Config{ActiveNetParams: params}}
	for _, sendAll := range []bool{false, true} {
		t.Run(map[bool]string{false: "regular send", true: "send all"}[sendAll],
			func(t *testing.T) {
				_, err := rpc.SendCoins(
					context.Background(), &lnrpc.SendCoinsRequest{
						Addr:    address.EncodeAddress(),
						SendAll: sendAll,
					},
				)
				require.ErrorContains(t, err, "witness-v1")
			},
		)
	}
}

func TestSendCoinsOnChainRejectsTaprootBeforeWallet(t *testing.T) {
	t.Parallel()

	params := chainreg.BTGRegressionNetParams
	address, err := btcutil.NewAddressTaproot(make([]byte, 32), params.Params)
	require.NoError(t, err)

	// SendMany uses this shared path. A nil server proves rejection happens
	// before dry-run or broadcast wallet calls.
	rpc := &rpcServer{cfg: &Config{ActiveNetParams: params}}
	_, err = rpc.sendCoinsOnChain(
		map[string]int64{address.EncodeAddress(): 100_000},
		chainfee.SatPerKWeight(1), 0, "test",
		nil, fn.NewSet[wire.OutPoint](),
	)
	require.ErrorContains(t, err, "witness-v1")
}
