package graphdb

import (
	"testing"

	"github.com/lightningnetwork/lnd/kvdb"
	"github.com/lightningnetwork/lnd/lnwire"
	"github.com/lightningnetwork/lnd/sqldb"
	"github.com/stretchr/testify/require"
)

// TestPendingLocalEdgeJournal checks that a funding-block disconnect retains
// both authenticated directions in storage even after the live edge is gone.
// The same test is run against KV and SQL by their respective build tags.
func TestPendingLocalEdgeJournal(t *testing.T) {
	ctx := t.Context()
	graph := MakeTestGraph(t)
	journal := makePendingLocalEdge(t, graph)

	require.NoError(t, graph.DeletePendingLocalEdge(
		ctx, journal.Info.ChannelID,
	))
	pending, err := graph.FetchPendingLocalEdges(ctx)
	require.NoError(t, err)
	require.Empty(t, pending)
}

// A corrupt pre-existing journal record must abort the graph transaction;
// deleting the live edge would otherwise make recovery impossible.
func TestPendingLocalEdgeJournalFailureRollsBackDisconnect(t *testing.T) {
	ctx := t.Context()
	graph := MakeTestGraph(t)
	local := createTestVertex(t, lnwire.GossipVersion1)
	peer := createTestVertex(t, lnwire.GossipVersion1)
	require.NoError(t, graph.SetSourceNode(ctx, local))
	info, first, second := createChannelEdge(
		local, peer, lnwire.GossipVersion1,
	)
	const height = uint32(200)
	info.ChannelID = lnwire.ShortChannelID{
		BlockHeight: height, TxIndex: 1,
	}.ToUint64()
	first.ChannelID = info.ChannelID
	second.ChannelID = info.ChannelID
	require.NoError(t, graph.AddChannelEdge(ctx, info))
	require.NoError(t, graph.UpdateEdgePolicy(ctx, first))
	require.NoError(t, graph.UpdateEdgePolicy(ctx, second))
	beforeInfo, beforeFirst, beforeSecond, err :=
		graph.FetchChannelEdgesByID(ctx, info.ChannelID)
	require.NoError(t, err)

	switch store := graph.db.(type) {
	case *KVStore:
		err = kvdb.Update(store.db, func(tx kvdb.RwTx) error {
			meta, err := tx.CreateTopLevelBucket(graphMetaBucket)
			if err != nil {
				return err
			}
			bucket, err := meta.CreateBucketIfNotExists(
				pendingLocalEdgeBucket,
			)
			if err != nil {
				return err
			}
			return bucket.Put(channelIDToBytes(info.ChannelID),
				[]byte{0xff})
		}, func() {})
	case *SQLStore:
		err = store.db.ExecTx(
			ctx, sqldb.WriteTxOpt(), func(db SQLQueries) error {
				return db.PutPendingLocalEdge(
					ctx, channelIDToBytes(info.ChannelID),
					[]byte{0xff},
				)
			}, func() {},
		)
	default:
		t.Fatalf("unsupported test store %T", store)
	}
	require.NoError(t, err)
	_, err = graph.DisconnectBlockAtHeight(
		ctx, height, local.PubKeyBytes,
	)
	require.Error(t, err)
	afterInfo, afterFirst, afterSecond, err :=
		graph.FetchChannelEdgesByID(ctx, info.ChannelID)
	require.NoError(t, err)
	require.Equal(t, beforeInfo, afterInfo)
	require.Equal(t, beforeFirst, afterFirst)
	require.Equal(t, beforeSecond, afterSecond)
}

func makePendingLocalEdge(t *testing.T,
	graph *ChannelGraph, highFeatures ...bool) *PendingLocalEdge {

	ctx := t.Context()
	local := createTestVertex(t, lnwire.GossipVersion1)
	peer := createTestVertex(t, lnwire.GossipVersion1)
	require.NoError(t, graph.SetSourceNode(ctx, local))

	info, first, second := createChannelEdge(
		local, peer, lnwire.GossipVersion1,
	)
	if len(highFeatures) != 0 && highFeatures[0] {
		info.Features = lnwire.NewFeatureVector(
			lnwire.NewRawFeatureVector(8001), lnwire.Features,
		)
	}
	if len(highFeatures) > 1 && highFeatures[1] {
		// Unknown odd TLV type 9 with 9991 bytes of payload. The
		// resulting opaque field is 9995 bytes; MaxHTLC adds another
		// eight bytes to the serialized policy.
		opaque := append(
			[]byte{9, 0xfd, 0x27, 0x07}, make([]byte, 9991)...,
		)
		first.ExtraOpaqueData = opaque
		second.ExtraOpaqueData = opaque
	}
	const fundingHeight = uint32(200)
	info.ChannelID = lnwire.ShortChannelID{
		BlockHeight: fundingHeight,
		TxIndex:     1,
	}.ToUint64()
	first.ChannelID = info.ChannelID
	second.ChannelID = info.ChannelID
	require.NoError(t, graph.AddChannelEdge(ctx, info))
	require.NoError(t, graph.UpdateEdgePolicy(ctx, first))
	require.NoError(t, graph.UpdateEdgePolicy(ctx, second))

	oldInfo, oldFirst, oldSecond, err := graph.FetchChannelEdgesByID(
		ctx, info.ChannelID,
	)
	require.NoError(t, err)
	_, err = graph.DisconnectBlockAtHeight(
		ctx, fundingHeight, local.PubKeyBytes,
	)
	require.NoError(t, err)
	has, _, err := graph.HasChannelEdge(
		ctx, lnwire.GossipVersion1, info.ChannelID,
	)
	require.NoError(t, err)
	require.False(t, has)

	pending, err := graph.FetchPendingLocalEdges(ctx)
	require.NoError(t, err)
	require.Len(t, pending, 1)
	require.Equal(t, oldInfo, pending[0].Info)
	require.Equal(t, oldFirst, pending[0].Policies[0])
	require.Equal(t, oldSecond, pending[0].Policies[1])
	return pending[0]
}
