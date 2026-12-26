//go:build test_db_sqlite && !test_db_postgres

package graphdb

import (
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/btcsuite/btcd/chaincfg"
	"github.com/lightningnetwork/lnd/sqldb"
	"github.com/stretchr/testify/require"
)

func TestPendingLocalEdgeJournalSQLiteReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "graph.sqlite")
	openGraph := func() (*ChannelGraph, *sqldb.SqliteStore) {
		db, err := sqldb.NewSqliteStore(
			&sqldb.SqliteConfig{}, path,
		)
		require.NoError(t, err)
		require.NoError(t, db.ApplyAllMigrations(
			t.Context(), sqldb.GetMigrations(),
		))
		executor := sqldb.NewTransactionExecutor(
			db.BaseDB, func(tx *sql.Tx) SQLQueries {
				return db.WithTx(tx)
			},
		)
		store, err := NewSQLStore(&SQLStoreConfig{
			ChainHash: *chaincfg.MainNetParams.GenesisHash,
			QueryCfg:  sqldb.DefaultSQLiteConfig(),
		}, executor)
		require.NoError(t, err)
		graph, err := NewChannelGraph(
			store, WithSyncGraphCachePopulation(),
		)
		require.NoError(t, err)
		require.NoError(t, graph.Start())
		return graph, db
	}

	graph, db := openGraph()
	// Feature bit 8001 exceeds the historic KV graph decoder's 900-byte
	// feature cap and must still survive an SQL journal reopen.
	expected := makePendingLocalEdge(t, graph, true, true)
	require.NoError(t, graph.Stop())
	require.NoError(t, db.DB.Close())

	reopened, db := openGraph()
	defer func() {
		require.NoError(t, reopened.Stop())
		require.NoError(t, db.DB.Close())
	}()
	pending, err := reopened.FetchPendingLocalEdges(t.Context())
	require.NoError(t, err)
	require.Equal(t, []*PendingLocalEdge{expected}, pending)
}
