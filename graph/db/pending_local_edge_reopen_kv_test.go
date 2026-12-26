//go:build !test_db_sqlite && !test_db_postgres

package graphdb

import (
	"testing"
	"time"

	"github.com/lightningnetwork/lnd/kvdb"
	"github.com/stretchr/testify/require"
)

func TestPendingLocalEdgeJournalKVReopen(t *testing.T) {
	path := t.TempDir()
	config := &kvdb.BoltBackendConfig{
		DBPath:     path,
		DBFileName: "graph.db",
		DBTimeout:  time.Second,
	}
	openGraph := func() (*ChannelGraph, kvdb.Backend) {
		backend, err := kvdb.GetBoltBackend(config)
		require.NoError(t, err)
		store, err := NewKVStore(backend)
		require.NoError(t, err)
		graph, err := NewChannelGraph(
			store, WithSyncGraphCachePopulation(),
		)
		require.NoError(t, err)
		require.NoError(t, graph.Start())
		return graph, backend
	}

	graph, backend := openGraph()
	expected := makePendingLocalEdge(t, graph)
	require.NoError(t, graph.Stop())
	require.NoError(t, backend.Close())

	reopened, backend := openGraph()
	defer func() {
		require.NoError(t, reopened.Stop())
		require.NoError(t, backend.Close())
	}()
	pending, err := reopened.FetchPendingLocalEdges(t.Context())
	require.NoError(t, err)
	require.Equal(t, []*PendingLocalEdge{expected}, pending)
}
