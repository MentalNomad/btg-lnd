package graph

import (
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/wire"
	graphdb "github.com/lightningnetwork/lnd/graph/db"
	"github.com/lightningnetwork/lnd/graph/db/models"
	"github.com/lightningnetwork/lnd/lnwire"
	"github.com/lightningnetwork/lnd/routing/route"
	"github.com/stretchr/testify/require"
)

type reorgOnUtxoChain struct {
	*mockChain
	replacement *wire.MsgBlock
	height      uint32
	once        sync.Once
	switched    chan struct{}
}

func (c *reorgOnUtxoChain) GetUtxo(op *wire.OutPoint, script []byte,
	heightHint uint32, cancel <-chan struct{}) (*wire.TxOut, error) {

	output, err := c.mockChain.GetUtxo(op, script, heightHint, cancel)
	c.once.Do(func() {
		c.mockChain.addBlock(c.replacement, c.height, 7)
		close(c.switched)
	})
	return output, err
}

// TestReincludedFundingRetainsLocalEdge covers the build13 funding reorg
// failure. A disconnected, locally active channel's
// funding transaction is mined again at the same height and index. The graph
// must regain the edge before the router can use the still-active channel.
func TestReincludedFundingRetainsLocalEdge(t *testing.T) {
	ctx := createTestCtxSingleNode(t, 101)
	const fundingHeight = uint32(102)
	const chanValue = 10000

	node1, err := ctx.graph.SourceNode(t.Context())
	require.NoError(t, err)
	node2 := createTestNode(t)
	script, fundingTx, fundingPoint, scid := createChannelEdge(
		t, bitcoinKey1.SerializeCompressed(),
		bitcoinKey2.SerializeCompressed(), chanValue, fundingHeight,
	)
	scid.TxIndex = 1
	coinbase := wire.NewMsgTx(1)
	coinbase.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Index: 0xffffffff,
	}})
	coinbase.AddTxOut(&wire.TxOut{Value: 50})
	original := &wire.MsgBlock{Transactions: []*wire.MsgTx{
		coinbase, fundingTx,
	}}
	ctx.chain.addBlock(original, fundingHeight, 1)
	ctx.chain.setBestBlock(int32(fundingHeight))
	ctx.chainView.notifyBlock(
		original.BlockHash(), fundingHeight, original.Transactions, t,
	)

	edge, err := models.NewV1Channel(
		scid.ToUint64(), *chaincfg.SimNetParams.GenesisHash,
		node1.PubKeyBytes, node2.PubKeyBytes,
		&models.ChannelV1Fields{
			BitcoinKey1Bytes: route.NewVertex(bitcoinKey1),
			BitcoinKey2Bytes: route.NewVertex(bitcoinKey2),
		},
		models.WithCapacity(chanValue),
		models.WithChannelPoint(*fundingPoint),
		models.WithFundingScript(script),
	)
	require.NoError(t, err)
	require.NoError(t, ctx.builder.AddEdge(t.Context(), edge))
	for _, flags := range []lnwire.ChanUpdateChanFlags{0, 1} {
		require.NoError(t, ctx.builder.UpdateEdge(
			t.Context(), &models.ChannelEdgePolicy{
				Version:                   lnwire.GossipVersion1,
				SigBytes:                  testSig.Serialize(),
				ChannelID:                 edge.ChannelID,
				LastUpdate:                time.Now().Add(-time.Minute),
				TimeLockDelta:             10,
				MinHTLC:                   1,
				FeeBaseMSat:               10,
				FeeProportionalMillionths: 10000,
				ChannelFlags:              flags,
			},
		))
	}
	waitForEdge := func(want bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			has, zombie, err := ctx.graph.HasChannelEdge(
				t.Context(), scid.ToUint64(),
			)
			require.NoError(t, err)
			if has == want && !zombie {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("channel edge presence did not become %v", want)
	}
	waitForHeight := func(want uint32) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if ctx.builder.SyncedHeight() == want {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("graph height did not become %d", want)
	}
	waitForPolicies := func() (*models.ChannelEdgePolicy,
		*models.ChannelEdgePolicy) {

		t.Helper()
		// A policy can be visible in the DB before UpdateEdgePolicy
		// applies it to the routing cache. The builder clears this
		// fixture's only journal entry after both updates return.
		require.Eventually(t, func() bool {
			pending, err := ctx.graph.FetchPendingLocalEdges(t.Context())
			return err == nil && len(pending) == 0
		}, 5*time.Second, 10*time.Millisecond)

		_, first, second, err := ctx.graph.FetchChannelEdgesByID(
			t.Context(), scid.ToUint64(),
		)
		require.NoError(t, err)
		require.NotNil(t, first)
		require.NotNil(t, second)
		return first, second
	}
	advancePastFunding := func(nonce uint32) *wire.MsgBlock {
		t.Helper()
		barrier := &wire.MsgBlock{Transactions: []*wire.MsgTx{coinbase}}
		ctx.chain.addBlock(barrier, fundingHeight+1, nonce)
		ctx.chain.setBestBlock(int32(fundingHeight + 1))
		ctx.chainView.notifyBlock(
			barrier.BlockHash(), fundingHeight+1,
			barrier.Transactions, t,
		)
		waitForHeight(fundingHeight + 1)
		return barrier
	}
	rewindPastFunding := func(barrier *wire.MsgBlock) {
		t.Helper()
		ctx.chain.setBestBlock(int32(fundingHeight))
		ctx.chainView.notifyStaleBlock(
			barrier.BlockHash(), fundingHeight+1,
			barrier.Transactions, t,
		)
		waitForHeight(fundingHeight)
	}
	waitForEdge(true)
	_, localPolicy, remotePolicy, err := ctx.graph.FetchChannelEdgesByID(
		t.Context(), scid.ToUint64(),
	)
	require.NoError(t, err)
	require.NotNil(t, localPolicy)
	require.NotNil(t, remotePolicy)
	originalLocal, originalRemote := *localPolicy, *remotePolicy

	ctx.chain.setBestBlock(101)
	ctx.chainView.notifyStaleBlock(
		original.BlockHash(), fundingHeight, original.Transactions, t,
	)
	waitForEdge(false)
	pending, err := ctx.graph.FetchPendingLocalEdges(t.Context())
	require.NoError(t, err)
	require.Len(t, pending, 1)
	require.Equal(t, edge.ChannelID, pending[0].Info.ChannelID)

	replacement := &wire.MsgBlock{Transactions: []*wire.MsgTx{
		coinbase, fundingTx,
	}}
	ctx.chain.addBlock(replacement, fundingHeight, 2)
	require.NotEqual(t, original.BlockHash(), replacement.BlockHash())
	ctx.chain.setBestBlock(int32(fundingHeight))
	ctx.chainView.notifyBlock(
		replacement.BlockHash(), fundingHeight,
		replacement.Transactions, t,
	)
	waitForEdge(true)
	localPolicy, remotePolicy = waitForPolicies()
	require.Equal(t, originalLocal, *localPolicy)
	require.Equal(t, originalRemote, *remotePolicy)

	var directed *graphdb.DirectedChannel
	require.NoError(t, ctx.graph.ForEachNodeDirectedChannel(
		t.Context(), node1.PubKeyBytes,
		func(channel *graphdb.DirectedChannel) error {
			if channel.ChannelID == scid.ToUint64() {
				directed = channel.DeepCopy()
			}
			return nil
		}, func() { directed = nil },
	))
	require.NotNil(t, directed)
	require.True(t, directed.OutPolicySet)
	require.NotNil(t, directed.InPolicy)

	// A transaction that is re-included but spent in the same replacement
	// block must not make the channel routable.
	ctx.chain.setBestBlock(101)
	ctx.chainView.notifyStaleBlock(
		replacement.BlockHash(), fundingHeight,
		replacement.Transactions, t,
	)
	waitForHeight(101)
	waitForEdge(false)
	spend := wire.NewMsgTx(2)
	spend.AddTxIn(&wire.TxIn{PreviousOutPoint: *fundingPoint})
	spend.AddTxOut(&wire.TxOut{Value: chanValue - 1})
	spentReplacement := &wire.MsgBlock{Transactions: []*wire.MsgTx{
		coinbase, fundingTx, spend,
	}}
	ctx.chain.addBlock(spentReplacement, fundingHeight, 3)
	ctx.chain.setBestBlock(int32(fundingHeight))
	ctx.chainView.notifyBlock(
		spentReplacement.BlockHash(), fundingHeight,
		spentReplacement.Transactions, t,
	)
	waitForHeight(fundingHeight)
	spentBarrier := advancePastFunding(13)
	waitForEdge(false)

	// If a later replacement excludes the funding transaction entirely,
	// the retained candidate must remain unavailable.
	rewindPastFunding(spentBarrier)
	ctx.chain.setBestBlock(101)
	ctx.chainView.notifyStaleBlock(
		spentReplacement.BlockHash(), fundingHeight,
		spentReplacement.Transactions, t,
	)
	waitForHeight(101)
	absentReplacement := &wire.MsgBlock{Transactions: []*wire.MsgTx{
		coinbase,
	}}
	ctx.chain.addBlock(absentReplacement, fundingHeight, 4)
	ctx.chain.setBestBlock(int32(fundingHeight))
	ctx.chainView.notifyBlock(
		absentReplacement.BlockHash(), fundingHeight,
		absentReplacement.Transactions, t,
	)
	waitForHeight(fundingHeight)
	absentBarrier := advancePastFunding(14)
	waitForEdge(false)

	// The candidate can recover after another disconnect, once the exact
	// funding output returns unspent at the original SCID.
	rewindPastFunding(absentBarrier)
	ctx.chain.setBestBlock(101)
	ctx.chainView.notifyStaleBlock(
		absentReplacement.BlockHash(), fundingHeight,
		absentReplacement.Transactions, t,
	)
	waitForHeight(101)
	finalReplacement := &wire.MsgBlock{Transactions: []*wire.MsgTx{
		coinbase, fundingTx,
	}}
	ctx.chain.addBlock(finalReplacement, fundingHeight, 5)
	ctx.chain.setBestBlock(int32(fundingHeight))
	ctx.chainView.notifyBlock(
		finalReplacement.BlockHash(), fundingHeight,
		finalReplacement.Transactions, t,
	)
	waitForEdge(true)
	waitForPolicies()

	// If the backend changes branches during GetUtxo, an unspent funding
	// output at another transaction index does not validate the old SCID.
	ctx.chain.setBestBlock(101)
	ctx.chainView.notifyStaleBlock(
		finalReplacement.BlockHash(), fundingHeight,
		finalReplacement.Transactions, t,
	)
	waitForHeight(101)
	waitForEdge(false)
	otherTx := wire.NewMsgTx(2)
	otherTx.AddTxOut(&wire.TxOut{Value: 1})
	otherPosition := &wire.MsgBlock{Transactions: []*wire.MsgTx{
		coinbase, otherTx, fundingTx,
	}}
	switchingChain := &reorgOnUtxoChain{
		mockChain:   ctx.chain,
		replacement: otherPosition,
		height:      fundingHeight,
		switched:    make(chan struct{}),
	}
	ctx.builder.cfg.Chain = switchingChain
	brieflyCanonical := &wire.MsgBlock{Transactions: []*wire.MsgTx{
		coinbase, fundingTx,
	}}
	ctx.chain.addBlock(brieflyCanonical, fundingHeight, 6)
	ctx.chain.setBestBlock(int32(fundingHeight))
	ctx.chainView.notifyBlock(
		brieflyCanonical.BlockHash(), fundingHeight,
		brieflyCanonical.Transactions, t,
	)
	select {
	case <-switchingChain.switched:
	case <-time.After(5 * time.Second):
		t.Fatal("backend did not change during funding validation")
	}
	advancePastFunding(15)
	waitForEdge(false)
}

// TestOfflineReincludedFundingRestoresLocalEdge exercises startup graph sync
// after the backend changed branches while the builder was stopped. Only the
// exact, still-unspent funding output at the original SCID may regain its
// authenticated local policies.
func TestOfflineReincludedFundingRestoresLocalEdge(t *testing.T) {
	for _, tc := range []struct {
		name             string
		reincluded       bool
		spent            bool
		forkAtInitialTip bool
		shorterTip       bool
		crashAfterPrune  bool
		assumeValid      bool
		conflictingEdge  bool
		pendingProof     bool
		existingProof    bool
	}{
		{name: "same funding output", reincluded: true},
		{
			name:       "same funding output after crash during rewind",
			reincluded: true, crashAfterPrune: true,
		},
		{
			name:       "same funding output after crash with assumed validity",
			reincluded: true, crashAfterPrune: true,
			assumeValid: true,
		},
		{
			name:       "conflicting edge at same funding outpoint",
			reincluded: true, crashAfterPrune: true,
			conflictingEdge: true,
		},
		{
			name:       "recover proof onto existing edge",
			reincluded: true, crashAfterPrune: true,
			pendingProof: true,
		},
		{
			name:       "accept existing proof during recovery",
			reincluded: true, crashAfterPrune: true,
			existingProof: true,
		},
		{name: "funding absent"},
		{name: "funding spent", reincluded: true, spent: true},
		{
			name:             "fork at initial graph tip",
			reincluded:       true,
			forkAtInitialTip: true,
		},
		{name: "shorter replacement tip", reincluded: true,
			shorterTip: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := createTestCtxSingleNode(t, 101)
			const fundingHeight = uint32(102)
			const chanValue = 10000

			node1, err := ctx.graph.SourceNode(t.Context())
			require.NoError(t, err)
			node2 := createTestNode(t)
			script, fundingTx, fundingPoint, scid :=
				createChannelEdge(
					t, bitcoinKey1.SerializeCompressed(),
					bitcoinKey2.SerializeCompressed(),
					chanValue, fundingHeight,
				)
			scid.TxIndex = 1
			coinbase := wire.NewMsgTx(1)
			coinbase.AddTxIn(&wire.TxIn{
				PreviousOutPoint: wire.OutPoint{Index: 0xffffffff},
			})
			coinbase.AddTxOut(&wire.TxOut{Value: 50})
			originalFunding := &wire.MsgBlock{
				Transactions: []*wire.MsgTx{coinbase, fundingTx},
			}
			ctx.chain.addBlock(originalFunding, fundingHeight, 1)
			ctx.chain.setBestBlock(int32(fundingHeight))
			ctx.chainView.notifyBlock(
				originalFunding.BlockHash(), fundingHeight,
				originalFunding.Transactions, t,
			)
			originalTip := &wire.MsgBlock{
				Transactions: []*wire.MsgTx{coinbase},
			}
			ctx.chain.addBlock(originalTip, fundingHeight+1, 2)
			ctx.chain.setBestBlock(int32(fundingHeight + 1))
			ctx.chainView.notifyBlock(
				originalTip.BlockHash(), fundingHeight+1,
				originalTip.Transactions, t,
			)
			require.Eventually(t, func() bool {
				return ctx.builder.SyncedHeight() == fundingHeight+1
			}, 5*time.Second, 10*time.Millisecond)

			edge, err := models.NewV1Channel(
				scid.ToUint64(),
				*chaincfg.SimNetParams.GenesisHash,
				node1.PubKeyBytes, node2.PubKeyBytes,
				&models.ChannelV1Fields{
					BitcoinKey1Bytes: route.NewVertex(bitcoinKey1),
					BitcoinKey2Bytes: route.NewVertex(bitcoinKey2),
				},
				models.WithCapacity(chanValue),
				models.WithChannelPoint(*fundingPoint),
				models.WithFundingScript(script),
			)
			require.NoError(t, err)
			require.NoError(t, ctx.builder.AddEdge(t.Context(), edge))
			for _, flags := range []lnwire.ChanUpdateChanFlags{0, 1} {
				require.NoError(t, ctx.builder.UpdateEdge(
					t.Context(), &models.ChannelEdgePolicy{
						Version:       lnwire.GossipVersion1,
						SigBytes:      testSig.Serialize(),
						ChannelID:     edge.ChannelID,
						LastUpdate:    time.Now().Add(-time.Minute),
						TimeLockDelta: 10,
						MinHTLC:       1,
						FeeBaseMSat:   10,
						ChannelFlags:  flags,
					},
				))
			}
			proof := models.NewV1ChannelAuthProof(
				testSig.Serialize(), testSig.Serialize(),
				testSig.Serialize(), testSig.Serialize(),
			)
			if tc.pendingProof {
				require.NoError(t, ctx.graph.ChannelGraph.AddEdgeProof(
					t.Context(), *scid, proof,
				))
			}
			_, oldFirst, oldSecond, err :=
				ctx.graph.FetchChannelEdgesByID(
					t.Context(), scid.ToUint64(),
				)
			require.NoError(t, err)
			require.NotNil(t, oldFirst)
			require.NotNil(t, oldSecond)
			require.NoError(t, ctx.builder.Stop())
			if tc.forkAtInitialTip {
				ctx.chain.addBlock(&wire.MsgBlock{
					Transactions: []*wire.MsgTx{coinbase},
				}, 101, 5)
			}

			replacementTxs := []*wire.MsgTx{coinbase}
			if tc.reincluded {
				replacementTxs = append(replacementTxs, fundingTx)
			}
			replacementFunding := &wire.MsgBlock{
				Transactions: replacementTxs,
			}
			ctx.chain.addBlock(replacementFunding, fundingHeight, 3)
			replacementTipTxs := []*wire.MsgTx{coinbase}
			if tc.spent {
				spend := wire.NewMsgTx(2)
				spend.AddTxIn(&wire.TxIn{
					PreviousOutPoint: *fundingPoint,
				})
				spend.AddTxOut(&wire.TxOut{Value: chanValue - 1})
				replacementTipTxs = append(
					replacementTipTxs, spend,
				)
			}
			replacementTip := &wire.MsgBlock{
				Transactions: replacementTipTxs,
			}
			ctx.chain.addBlock(replacementTip, fundingHeight+1, 4)
			if tc.shorterTip {
				ctx.chain.setBestBlock(int32(fundingHeight - 1))
			} else {
				ctx.chain.setBestBlock(int32(fundingHeight + 1))
			}
			require.NotEqual(
				t, originalFunding.BlockHash(),
				replacementFunding.BlockHash(),
			)
			require.NotEqual(
				t, originalTip.BlockHash(),
				replacementTip.BlockHash(),
			)
			if tc.crashAfterPrune {
				// Simulate a process dying after the graph transaction
				// removes the stale edge, before the builder restores it.
				// The fresh builder must recover without its old map.
				_, err := ctx.graph.DisconnectBlockAtHeight(
					t.Context(), fundingHeight,
					ctx.builder.cfg.SelfNode,
				)
				require.NoError(t, err)
				present, _, err := ctx.graph.HasChannelEdge(
					t.Context(), scid.ToUint64(),
				)
				require.NoError(t, err)
				require.False(t, present)
			}
			if tc.conflictingEdge {
				conflict := *edge
				conflict.Capacity++
				require.NoError(t, ctx.graph.ChannelGraph.AddChannelEdge(
					t.Context(), &conflict,
				))
			}
			if tc.pendingProof || tc.existingProof {
				same := *edge
				require.NoError(t, ctx.graph.ChannelGraph.AddChannelEdge(
					t.Context(), &same,
				))
				if tc.existingProof {
					require.NoError(t, ctx.graph.ChannelGraph.AddEdgeProof(
						t.Context(), *scid, proof,
					))
				}
			}
			if tc.assumeValid {
				ctx.builder.cfg.AssumeChannelValid = true
			}

			ctx.RestartBuilder(t)
			has, zombie, err := ctx.graph.HasChannelEdge(
				t.Context(), scid.ToUint64(),
			)
			require.NoError(t, err)
			require.False(t, zombie)
			require.Equal(
				t, tc.reincluded && !tc.spent && !tc.shorterTip,
				has,
			)
			if tc.conflictingEdge {
				stored, first, second, err :=
					ctx.graph.FetchChannelEdgesByID(
						t.Context(), scid.ToUint64(),
					)
				require.NoError(t, err)
				require.Equal(t, chanValue+1, int(stored.Capacity))
				require.Nil(t, first)
				require.Nil(t, second)
				pending, err := ctx.graph.FetchPendingLocalEdges(
					t.Context(),
				)
				require.NoError(t, err)
				require.Len(t, pending, 1)
				require.Equal(t, edge.ChannelID,
					pending[0].Info.ChannelID)
				return
			}
			if tc.shorterTip {
				ctx.chain.setBestBlock(int32(fundingHeight))
				ctx.chainView.notifyBlock(
					replacementFunding.BlockHash(),
					fundingHeight,
					replacementFunding.Transactions, t,
				)
				require.Eventually(t, func() bool {
					present, zombie, err :=
						ctx.graph.HasChannelEdge(
							t.Context(), scid.ToUint64(),
						)
					if err != nil || !present || zombie {
						return false
					}
					_, first, second, err :=
						ctx.graph.FetchChannelEdgesByID(
							t.Context(), scid.ToUint64(),
						)
					return err == nil &&
						reflect.DeepEqual(oldFirst, first) &&
						reflect.DeepEqual(oldSecond, second)
				}, 5*time.Second, 10*time.Millisecond)
				has = true
			}
			if has {
				stored, first, second, err :=
					ctx.graph.FetchChannelEdgesByID(
						t.Context(), scid.ToUint64(),
					)
				require.NoError(t, err)
				require.Equal(t, oldFirst, first)
				require.Equal(t, oldSecond, second)
				if tc.pendingProof || tc.existingProof {
					require.Equal(t, proof, stored.AuthProof)
					pending, err := ctx.graph.FetchPendingLocalEdges(
						t.Context(),
					)
					require.NoError(t, err)
					require.Empty(t, pending)
				}
			}
		})
	}
}

func TestMergeDisconnectedLocalEdgeRetainsMissingPolicy(t *testing.T) {
	point := wire.OutPoint{Index: 2}
	newer := &models.ChannelEdgePolicy{
		LastUpdate: time.Unix(200, 0),
	}
	older := &models.ChannelEdgePolicy{
		LastUpdate: time.Unix(100, 0),
	}
	previous := &disconnectedLocalEdge{
		info: &models.ChannelEdgeInfo{ChannelPoint: point},
		policies: [2]*models.ChannelEdgePolicy{
			newer, newer,
		},
	}
	current := &disconnectedLocalEdge{
		info: &models.ChannelEdgeInfo{ChannelPoint: point},
		policies: [2]*models.ChannelEdgePolicy{
			older, nil,
		},
	}
	merged := mergeDisconnectedLocalEdge(previous, current)
	require.Same(t, newer, merged.policies[0])
	require.Same(t, newer, merged.policies[1])

	// The same SCID can represent another funding transaction after a
	// reorg. Its distinct outpoint must never inherit the old policies.
	other := &disconnectedLocalEdge{
		info: &models.ChannelEdgeInfo{
			ChannelPoint: wire.OutPoint{Index: 3},
		},
	}
	require.Same(t, other, mergeDisconnectedLocalEdge(previous, other))
	require.Nil(t, other.policies[0])
}
