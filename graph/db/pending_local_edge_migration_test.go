//go:build !test_db_sqlite && !test_db_postgres

package graphdb

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/lightningnetwork/lnd/kvdb"
	"github.com/lightningnetwork/lnd/sqldb"
	"github.com/lightningnetwork/lnd/sqldb/sqlc"
	"github.com/stretchr/testify/require"
)

func TestPendingLocalEdgeJournalKVToSQLMigration(t *testing.T) {
	ctx := t.Context()
	backend, err := kvdb.GetBoltBackend(&kvdb.BoltBackendConfig{
		DBPath:     t.TempDir(),
		DBFileName: "graph.db",
		DBTimeout:  time.Second,
	})
	require.NoError(t, err)
	defer func() { require.NoError(t, backend.Close()) }()
	store, err := NewKVStore(backend)
	require.NoError(t, err)
	graph, err := NewChannelGraph(store, WithSyncGraphCachePopulation())
	require.NoError(t, err)
	require.NoError(t, graph.Start())
	expected := makePendingLocalEdge(t, graph)
	require.NoError(t, graph.Stop())

	sqlDB, err := sqldb.NewSqliteStore(
		&sqldb.SqliteConfig{}, filepath.Join(t.TempDir(), "graph.db"),
	)
	require.NoError(t, err)
	defer func() { require.NoError(t, sqlDB.DB.Close()) }()
	migrations := sqldb.GetMigrations()
	require.NoError(t, sqlDB.ApplyAllMigrations(
		ctx, migrations[:len(migrations)-1],
	))
	version, dirty, err := sqlDB.GetSchemaVersion()
	require.NoError(t, err)
	require.False(t, dirty)
	require.Equal(t, 15, version)

	migrations[len(migrations)-1].MigrationFn = func(tx *sqlc.Queries) error {
		return ImportPendingLocalEdgesToSQL(ctx, backend, tx)
	}
	require.NoError(t, sqlDB.ApplyAllMigrations(ctx, migrations))
	version, dirty, err = sqlDB.GetSchemaVersion()
	require.NoError(t, err)
	require.False(t, dirty)
	require.Equal(t, 16, version)
	rows, err := sqlDB.ListPendingLocalEdges(ctx)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	imported, err := decodePendingLocalEdge(rows[0].Payload)
	require.NoError(t, err)
	require.Equal(t, expected, imported)
	stillInKV, err := store.FetchPendingLocalEdges(ctx)
	require.NoError(t, err)
	require.Equal(t, []*PendingLocalEdge{expected}, stillInKV)
}
