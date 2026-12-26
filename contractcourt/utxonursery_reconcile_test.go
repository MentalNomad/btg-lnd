package contractcourt

import (
	"errors"
	"testing"

	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/wire"
	"github.com/lightningnetwork/lnd/channeldb"
	"github.com/lightningnetwork/lnd/fn/v2"
	"github.com/lightningnetwork/lnd/input"
	"github.com/lightningnetwork/lnd/lntest/mock"
	"github.com/lightningnetwork/lnd/sweep"
	"github.com/stretchr/testify/require"
)

type nurseryReconcileChain struct {
	mock.ChainIO
	bestHash   chainhash.Hash
	blocks     map[int64]*wire.MsgBlock
	readErr    error
	failHeight int64
}

func (c *nurseryReconcileChain) GetBestBlock() (*chainhash.Hash, int32, error) {
	return &c.bestHash, c.BestHeight, nil
}

func (c *nurseryReconcileChain) GetBlockHash(
	height int64) (*chainhash.Hash, error) {

	if c.readErr != nil &&
		(c.failHeight == 0 || c.failHeight == height) {
		return nil, c.readErr
	}
	block := c.blocks[height]
	if block == nil {
		return nil, errors.New("block unavailable")
	}
	hash := block.BlockHash()
	return &hash, nil
}

// TestNurseryStartupReconcilesEveryChannel ensures the read transaction reset
// for one channel does not discard outputs found in earlier channel buckets.
// It also checks that a later block read error cannot partially demote the
// already classified outputs.
func TestNurseryStartupReconcilesEveryChannel(t *testing.T) {
	for _, failSecondRead := range []bool{false, true} {
		name := "both disconnected"
		if failSecondRead {
			name = "later backend error"
		}
		t.Run(name, func(t *testing.T) {
			db, err := channeldb.MakeTestDB(t)
			require.NoError(t, err)
			store, err := NewNurseryStore(&chainHash, db)
			require.NoError(t, err)
			chain := &nurseryReconcileChain{
				ChainIO:  mock.ChainIO{BestHeight: 2269},
				bestHash: chainhash.Hash{2},
				blocks:   make(map[int64]*wire.MsgBlock),
			}
			for i, channel := range []wire.OutPoint{
				outPoints[0], outPoints[2],
			} {
				height := uint32(2125 + i)
				tx := wire.NewMsgTx(int32(2 + i))
				tx.AddTxOut(signDescriptors[0].Output)
				outpoint := wire.OutPoint{
					Hash: tx.TxHash(), Index: 0,
				}
				kid := makeKidOutput(
					&outpoint, &channel, 144,
					input.HtlcAcceptedSuccessSecondLevel,
					&signDescriptors[0], 0, fn.None[int32](),
				)
				require.NoError(t, store.Incubate(
					[]kidOutput{kid}, nil,
				))
				kid.SetConfHeight(height)
				require.NoError(t, store.PreschoolToKinder(
					&kid, 0,
				))
				chain.blocks[int64(height)] = &wire.MsgBlock{
					Header: wire.BlockHeader{Nonce: height},
				}
			}
			if failSecondRead {
				chain.readErr = errors.New("later block unavailable")
				chain.failHeight = 2126
			}
			nursery := NewUtxoNursery(&NurseryConfig{
				Store: store, ChainIO: chain,
			})
			err = nursery.reconcileKindergarten(
				&chain.bestHash, 2269,
			)
			if failSecondRead {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			preschools, err := store.FetchPreschools()
			require.NoError(t, err)
			if failSecondRead {
				require.Empty(t, preschools)
			} else {
				require.Len(t, preschools, 2)
			}
		})
	}
}

func (c *nurseryReconcileChain) GetBlock(
	hash *chainhash.Hash) (*wire.MsgBlock, error) {

	for _, block := range c.blocks {
		if block.BlockHash() == *hash {
			return block, nil
		}
	}
	return nil, errors.New("block unavailable")
}

// TestNurseryStartupReconcilesStaleKinder verifies that a persisted maturity
// is removed before it can be replayed when its original confirmation block
// no longer contains the output. Backend uncertainty and a timeout kid leave
// the old state untouched and fail closed.
func TestNurseryStartupReconcilesStaleKinder(t *testing.T) {
	for _, test := range []struct {
		name       string
		canonical  bool
		readErr    bool
		timeoutKid bool
		wantErr    bool
	}{
		{"canonical", true, false, false, false},
		{"disconnected", false, false, false, false},
		{"backend error", false, true, false, true},
		{"timeout needs crib", false, false, true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			db, err := channeldb.MakeTestDB(t)
			require.NoError(t, err)
			store, err := NewNurseryStore(&chainHash, db)
			require.NoError(t, err)

			tx := wire.NewMsgTx(2)
			tx.AddTxOut(signDescriptors[0].Output)
			outpoint := wire.OutPoint{Hash: tx.TxHash(), Index: 0}
			kid := makeKidOutput(
				&outpoint, &outPoints[0], 144,
				input.HtlcAcceptedSuccessSecondLevel,
				&signDescriptors[0], 0, fn.None[int32](),
			)
			if test.timeoutKid {
				kid.witnessType = input.HtlcOfferedTimeoutSecondLevel
			}
			require.NoError(t, store.Incubate([]kidOutput{kid}, nil))
			kid.SetConfHeight(2125)
			require.NoError(t, store.PreschoolToKinder(&kid, 0))

			block := &wire.MsgBlock{
				Header: wire.BlockHeader{Nonce: 2125},
			}
			if test.canonical {
				block.AddTransaction(tx)
			}
			chain := &nurseryReconcileChain{
				ChainIO:  mock.ChainIO{BestHeight: 2269},
				bestHash: chainhash.Hash{1},
				blocks:   map[int64]*wire.MsgBlock{2125: block},
			}
			if test.readErr {
				chain.readErr = errors.New("backend unavailable")
			}
			nursery := NewUtxoNursery(&NurseryConfig{
				Store: store, ChainIO: chain,
			})
			err = nursery.reconcileKindergarten(
				&chain.bestHash, 2269,
			)
			if test.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}

			oldClass, _, err := store.FetchClass(2269)
			require.NoError(t, err)
			preschools, err := store.FetchPreschools()
			require.NoError(t, err)
			if !test.canonical && !test.wantErr {
				require.Empty(t, oldClass)
				require.Len(t, preschools, 1)
				require.Zero(t, preschools[0].ConfHeight())
				report, err := nursery.NurseryReport(&outPoints[0])
				require.NoError(t, err)
				require.Equal(t, uint32(1), report.Htlcs[0].Stage)
			} else {
				require.Len(t, oldClass, 1)
				require.Empty(t, preschools)
			}
		})
	}
}

// TestNurseryPreSweepCanonicalClass checks that all due kids are validated
// before the first Sweeper offer. A disconnected peer in the same class or a
// backend error must latch the fault and leave both outputs in the store.
func TestNurseryPreSweepCanonicalClass(t *testing.T) {
	for _, test := range []struct {
		name          string
		omitSecond    bool
		backendError  bool
		expectedOffer int
	}{
		{"both canonical", false, false, 1},
		{"one disconnected", true, false, 0},
		{"backend uncertain", false, true, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			db, err := channeldb.MakeTestDB(t)
			require.NoError(t, err)
			store, err := NewNurseryStore(&chainHash, db)
			require.NoError(t, err)
			chain := &nurseryReconcileChain{
				ChainIO:  mock.ChainIO{BestHeight: 2269},
				bestHash: chainhash.Hash{3},
				blocks:   make(map[int64]*wire.MsgBlock),
			}
			block := &wire.MsgBlock{
				Header: wire.BlockHeader{Nonce: 2125},
			}
			var kids []kidOutput
			for i := 0; i < 2; i++ {
				tx := wire.NewMsgTx(int32(2 + i))
				tx.AddTxOut(signDescriptors[0].Output)
				outpoint := wire.OutPoint{
					Hash: tx.TxHash(), Index: 0,
				}
				kid := makeKidOutput(
					&outpoint, &outPoints[0], 144,
					input.HtlcAcceptedSuccessSecondLevel,
					&signDescriptors[0], 0, fn.None[int32](),
				)
				kids = append(kids, kid)
				if i == 0 || !test.omitSecond {
					block.AddTransaction(tx)
				}
			}
			chain.blocks[2125] = block
			require.NoError(t, store.Incubate(kids, nil))
			for i := range kids {
				kids[i].SetConfHeight(2125)
				require.NoError(t, store.PreschoolToKinder(
					&kids[i], 0,
				))
			}
			if test.backendError {
				chain.readErr = errors.New("backend unavailable")
			}
			offers := 0
			handoffError := errors.New("intentional handoff stop")
			nursery := NewUtxoNursery(&NurseryConfig{
				Store:   store,
				ChainIO: chain,
				Budget:  DefaultBudgetConfig(),
				SweepInput: func(input.Input, sweep.Params) (
					chan sweep.Result, error) {

					offers++
					return nil, handoffError
				},
			})
			err = nursery.graduateClass(2269)
			require.Error(t, err)
			require.Equal(t, test.expectedOffer, offers)
			oldClass, _, err := store.FetchClass(2269)
			require.NoError(t, err)
			require.Len(t, oldClass, 2)
			if test.expectedOffer == 0 {
				require.Error(t, nursery.fault)
				require.Error(t, nursery.graduateClass(2269))
				require.Zero(t, offers)
			} else {
				require.ErrorIs(t, nursery.graduateClass(2269),
					handoffError)
				require.Equal(t, 2, offers)
			}
		})
	}
}
