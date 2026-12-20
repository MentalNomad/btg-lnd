package lnd

import (
	"errors"
	"testing"

	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/wire"
	"github.com/lightningnetwork/lnd/chainreg"
	"github.com/lightningnetwork/lnd/channeldb"
	"github.com/lightningnetwork/lnd/lnwallet"
	"github.com/lightningnetwork/lnd/lnwallet/btcwallet"
	"github.com/lightningnetwork/lnd/lnwire"
	"github.com/stretchr/testify/require"
)

type btgFundingLocationChain struct {
	lnwallet.BlockChainIO
	height       int32
	block        *wire.MsgBlock
	hash         chainhash.Hash
	utxoErr      error
	utxoCalls    int
	blockErr     error
	hashChanged  bool
	hashRequests int
	tipChangesAt int
	tipRequests  int
}

func (c *btgFundingLocationChain) GetBestBlock() (*chainhash.Hash,
	int32, error) {

	c.tipRequests++
	if c.tipChangesAt != 0 && c.tipRequests >= c.tipChangesAt {
		changed := c.hash
		changed[0]++
		return &changed, c.height, nil
	}
	return &c.hash, c.height, nil
}

func (c *btgFundingLocationChain) GetBlockHash(int64) (*chainhash.Hash,
	error) {

	c.hashRequests++
	if c.hashChanged && c.hashRequests > 1 {
		changed := c.hash
		changed[0]++
		return &changed, nil
	}
	return &c.hash, nil
}

func (c *btgFundingLocationChain) GetBlock(*chainhash.Hash) (
	*wire.MsgBlock, error) {

	return c.block, c.blockErr
}

func (c *btgFundingLocationChain) GetUtxo(*wire.OutPoint, []byte,
	uint32, <-chan struct{}) (*wire.TxOut, error) {

	c.utxoCalls++
	return nil, c.utxoErr
}

func btgFundingLocationFixture() (*btgFundingLocationChain,
	*channeldb.OpenChannel, *wire.MsgTx) {

	funding := wire.NewMsgTx(2)
	funding.AddTxIn(&wire.TxIn{})
	funding.AddTxOut(&wire.TxOut{Value: 100_000,
		PkScript: []byte{0x00, 0x20, 0x01}})
	coinbase := wire.NewMsgTx(2)
	coinbase.AddTxIn(&wire.TxIn{})
	coinbase.AddTxOut(&wire.TxOut{Value: 50_000})
	channel := &channeldb.OpenChannel{
		FundingOutpoint: wire.OutPoint{Hash: funding.TxHash(), Index: 0},
		ShortChannelID: lnwire.ShortChannelID{
			BlockHeight: 2118, TxIndex: 1, TxPosition: 0,
		},
		Capacity: 100_000,
	}
	chain := &btgFundingLocationChain{
		height: 2124,
		block: &wire.MsgBlock{
			Transactions: []*wire.MsgTx{coinbase, funding},
		},
		utxoErr: btcwallet.ErrOutputSpent,
	}
	chain.hash = chain.block.BlockHash()
	return chain, channel, funding
}

// TestBTGFundingBeforeAddSuspendsOnlyStableMismatch exercises the live
// admission decision against a real channel database. A missing funding tx
// on one replacement tip is not enough to persist Borked.
func TestBTGFundingBeforeAddSuspendsOnlyStableMismatch(t *testing.T) {
	tests := []struct {
		name          string
		mutate        func(*btgFundingLocationChain)
		wantSuspended bool
	}{
		{name: "stable missing funding", wantSuspended: true},
		{
			name: "backend unavailable",
			mutate: func(c *btgFundingLocationChain) {
				c.blockErr = errors.New("backend unavailable")
			},
		},
		{
			name: "tip moves during recheck",
			mutate: func(c *btgFundingLocationChain) {
				c.tipChangesAt = 4
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			alice, _, err := lnwallet.CreateTestChannels(
				t, channeldb.SingleFunderBit,
			)
			require.NoError(t, err)
			channel := alice.State()
			scid := lnwire.ShortChannelID{
				BlockHeight: 2118, TxIndex: 1, TxPosition: 0,
			}
			require.NoError(t, channel.MarkAsOpen(scid))

			chain, _, _ := btgFundingLocationFixture()
			chain.block.Transactions = chain.block.Transactions[:1]
			chain.hash = chain.block.BlockHash()
			if test.mutate != nil {
				test.mutate(chain)
			}
			s := &server{
				cc:              &chainreg.ChainControl{ChainIO: chain},
				btgFundingReorg: newBTGFundingReorgGate(),
			}
			require.Error(t, s.checkBTGFundingBeforeAdd(channel))
			require.Equal(t, test.wantSuspended,
				s.btgFundingReorg.isSuspended(channel.FundingOutpoint))
			require.False(t,
				channel.HasChanStatus(channeldb.ChanStatusBorked))

			stored, err := channel.Db.FetchChannel(
				channel.FundingOutpoint,
			)
			require.NoError(t, err)
			require.False(t,
				stored.HasChanStatus(channeldb.ChanStatusBorked))
		})
	}
}

func TestBTGCanonicalFundingLocation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		mutate func(*btgFundingLocationChain, *channeldb.OpenChannel,
			*wire.MsgTx)
		want    bool
		wantErr string
	}{
		{name: "canonical", want: true},
		{
			name: "moved to another height",
			mutate: func(c *btgFundingLocationChain,
				_ *channeldb.OpenChannel, _ *wire.MsgTx) {

				c.block.Transactions = c.block.Transactions[:1]
			},
		},
		{
			name: "moved to another transaction index",
			mutate: func(c *btgFundingLocationChain,
				_ *channeldb.OpenChannel, _ *wire.MsgTx) {

				c.block.Transactions[0], c.block.Transactions[1] =
					c.block.Transactions[1], c.block.Transactions[0]
			},
		},
		{name: "spentness does not move scid", want: true},
		{
			name: "stored outpoint mismatched",
			mutate: func(_ *btgFundingLocationChain,
				channel *channeldb.OpenChannel, _ *wire.MsgTx) {

				channel.FundingOutpoint.Index = 1
			},
		},
		{
			name: "chain shorter than scid",
			mutate: func(c *btgFundingLocationChain,
				_ *channeldb.OpenChannel, _ *wire.MsgTx) {

				c.height = 2117
			},
			wantErr: "exceeds backend tip",
		},
		{
			name: "chain changes during check",
			mutate: func(c *btgFundingLocationChain,
				_ *channeldb.OpenChannel, _ *wire.MsgTx) {

				c.hashChanged = true
			},
			wantErr: "funding block changed",
		},
		{
			name: "tip changes during check",
			mutate: func(c *btgFundingLocationChain,
				_ *channeldb.OpenChannel, _ *wire.MsgTx) {

				c.tipChangesAt = 2
			},
			wantErr: "backend tip changed during SCID check",
		},
		{
			name: "backend error stops startup",
			mutate: func(c *btgFundingLocationChain,
				_ *channeldb.OpenChannel, _ *wire.MsgTx) {

				c.blockErr = errors.New("backend unavailable")
			},
			wantErr: "backend unavailable",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			chain, channel, tx := btgFundingLocationFixture()
			if test.mutate != nil {
				test.mutate(chain, channel, tx)
			}
			got, err := canonicalFundingLocation(
				chain, channel, chain.hash, chain.height,
			)
			require.Zero(t, chain.utxoCalls)
			if test.wantErr != "" {
				require.ErrorContains(t, err, test.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, test.want, got)
		})
	}
}

func TestBTGCanonicalFundingLocationRequiresCapturedTip(t *testing.T) {
	t.Parallel()

	chain, channel, _ := btgFundingLocationFixture()
	oldTip := chain.hash
	chain.hash[0]++
	canonical, err := canonicalFundingLocation(
		chain, channel, oldTip, chain.height,
	)
	require.False(t, canonical)
	require.ErrorContains(t, err, "backend tip changed before SCID check")
}
