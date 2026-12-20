//go:build test_db_sqlite && !test_db_postgres

package graphdb

import (
	"testing"

	"github.com/lightningnetwork/lnd/lnwire"
	"github.com/stretchr/testify/require"
)

// SQL may contain a malformed or migrated policy beyond the historic KV
// signature decoder bound. Journal validation must reject it before deletion.
func TestPendingLocalEdgeInvalidSignatureRollsBack(t *testing.T) {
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
	first.SigBytes = make([]byte, 81)
	require.NoError(t, graph.AddChannelEdge(ctx, info))
	require.NoError(t, graph.UpdateEdgePolicy(ctx, first))
	require.NoError(t, graph.UpdateEdgePolicy(ctx, second))

	_, err := graph.DisconnectBlockAtHeight(
		ctx, height, local.PubKeyBytes,
	)
	require.Error(t, err)
	has, _, err := graph.HasChannelEdge(
		ctx, lnwire.GossipVersion1, info.ChannelID,
	)
	require.NoError(t, err)
	require.True(t, has)
	pending, err := graph.FetchPendingLocalEdges(ctx)
	require.NoError(t, err)
	require.Empty(t, pending)
}
