package channeldb

import (
	"errors"
	"testing"

	"github.com/lightningnetwork/lnd/kvdb"
	"github.com/stretchr/testify/require"
)

func testNurseryProvenanceMode(t *testing.T, db *DB,
	want NurseryProvenanceMode) {

	t.Helper()
	require.NoError(t, kvdb.View(db, func(tx kvdb.RTx) error {
		mode, err := FetchNurseryProvenance(tx)
		if err != nil {
			return err
		}
		require.Equal(t, want, mode)
		return nil
	}, func() {}))
}

func TestNurseryProvenanceJournalEpochWipeLegacy(t *testing.T) {
	db := OpenForTesting(t, t.TempDir())
	testNurseryProvenanceMode(t, db, NurseryProvenanceLegacy)
	meta, err := db.FetchMeta()
	require.NoError(t, err)
	require.Equal(t, NurseryJournalRootVersion, meta.DbVersionNumber)

	// Wipe retains the nursery root and makes the provenance conservative.
	nurseryRoot := []byte("utxn-stale-test-chain")
	require.NoError(t, kvdb.Update(db, func(tx kvdb.RwTx) error {
		journal := tx.ReadWriteBucket(nurseryJournalBucketKey)
		if err := journal.Put([]byte("evidence"), []byte("persist")); err != nil {

			return err
		}
		_, err := tx.CreateTopLevelBucket(nurseryRoot)
		return err
	}, func() {}))
	require.NoError(t, db.Wipe())
	testNurseryProvenanceMode(t, db, NurseryProvenanceLegacy)
	require.NoError(t, kvdb.View(db, func(tx kvdb.RTx) error {
		require.NotNil(t, tx.ReadBucket(nurseryRoot))
		journal := tx.ReadBucket(nurseryJournalBucketKey)
		require.Equal(t, []byte("persist"),
			journal.Get([]byte("evidence")))
		return nil
	}, func() {}))
}

func TestNurseryProvenanceInterruptedWipe(t *testing.T) {
	db := OpenForTesting(t, t.TempDir())
	nurseryRoot := []byte("utxn-interrupted-wipe")
	require.NoError(t, kvdb.Update(db, func(tx kvdb.RwTx) error {
		_, err := tx.CreateTopLevelBucket(nurseryRoot)
		return err
	}, func() {}))

	// Model a process exit after Wipe's first transaction commits, before
	// initChannelDB has recreated the regular channel DB buckets.
	require.NoError(t, kvdb.Update(db, func(tx kvdb.RwTx) error {
		if err := putNurseryProvenance(
			tx, NurseryProvenanceLegacy,
		); err != nil {
			return err
		}
		for _, bucket := range dbTopLevelBuckets {
			if err := tx.DeleteTopLevelBucket(bucket); err != nil &&
				err != kvdb.ErrBucketNotFound {

				return err
			}
		}
		return nil
	}, func() {}))
	testNurseryProvenanceMode(t, db, NurseryProvenanceLegacy)
	_, err := db.FetchMeta()
	require.ErrorIs(t, err, ErrMetaNotFound)
	require.NoError(t, initChannelDB(db.Backend))
	testNurseryProvenanceMode(t, db, NurseryProvenanceLegacy)
	require.NoError(t, kvdb.View(db, func(tx kvdb.RTx) error {
		require.NotNil(t, tx.ReadBucket(nurseryRoot))
		return nil
	}, func() {}))
}

func TestNurseryProvenanceUpgradeAndReversion(t *testing.T) {
	for _, oldNurseryRoot := range []bool{false, true} {
		t.Run(map[bool]string{false: "absent root", true: "empty root"}[oldNurseryRoot], func(t *testing.T) {
			db := OpenForTesting(t, t.TempDir())
			require.NoError(t, kvdb.Update(db,
				func(tx kvdb.RwTx) error {
					if err := tx.DeleteTopLevelBucket(
						nurseryProvenanceBucketKey,
					); err != nil {
						return err
					}
					if oldNurseryRoot {
						if _, err := tx.CreateTopLevelBucket(
							[]byte("utxn-old-test-chain"),
						); err != nil {
							return err
						}
					}
					return putMeta(&Meta{DbVersionNumber: 35}, tx)
				}, func() {}))
			require.NoError(t, db.syncVersions(dbVersions))
			testNurseryProvenanceMode(
				t, db, NurseryProvenanceLegacy,
			)
			meta, err := db.FetchMeta()
			require.NoError(t, err)
			require.Equal(t, NurseryJournalRootVersion,
				meta.DbVersionNumber)
			require.ErrorIs(t, db.syncVersions(
				dbVersions[:len(dbVersions)-1],
			), ErrDBReversion)
		})
	}
}

func TestNurseryJournalUpgradeDemotesV36Fresh(t *testing.T) {
	db := OpenForTesting(t, t.TempDir())
	require.NoError(t, kvdb.Update(db, func(tx kvdb.RwTx) error {
		if err := putNurseryProvenance(
			tx, NurseryProvenanceFresh,
		); err != nil {
			return err
		}
		return putMeta(&Meta{
			DbVersionNumber: NurseryProvenanceVersion,
		}, tx)
	}, func() {}))
	require.NoError(t, db.syncVersions(dbVersions))
	testNurseryProvenanceMode(t, db, NurseryProvenanceLegacy)
	meta, err := db.FetchMeta()
	require.NoError(t, err)
	require.Equal(t, NurseryJournalRootVersion, meta.DbVersionNumber)
	require.ErrorIs(t, db.syncVersions(
		dbVersions[:len(dbVersions)-1],
	), ErrDBReversion)
}

func TestNurseryJournalRootUpgradeAndDryRun(t *testing.T) {
	db := OpenForTesting(t, t.TempDir())
	require.NoError(t, kvdb.Update(db, func(tx kvdb.RwTx) error {
		if err := tx.DeleteTopLevelBucket(
			nurseryJournalBucketKey,
		); err != nil {
			return err
		}
		return putMeta(&Meta{
			DbVersionNumber: NurseryJournalVersion,
		}, tx)
	}, func() {}))
	db.dryRun = true
	require.ErrorIs(t, db.syncVersions(dbVersions), ErrDryRunMigrationOK)
	db.dryRun = false
	meta, err := db.FetchMeta()
	require.NoError(t, err)
	require.Equal(t, NurseryJournalVersion, meta.DbVersionNumber)
	require.NoError(t, kvdb.View(db, func(tx kvdb.RTx) error {
		require.Nil(t, tx.ReadBucket(nurseryJournalBucketKey))
		return nil
	}, func() {}))
	require.NoError(t, db.syncVersions(dbVersions))
	meta, err = db.FetchMeta()
	require.NoError(t, err)
	require.Equal(t, NurseryJournalRootVersion, meta.DbVersionNumber)
	require.NoError(t, kvdb.View(db, func(tx kvdb.RTx) error {
		require.NotNil(t, tx.ReadBucket(nurseryJournalBucketKey))
		return nil
	}, func() {}))
	require.ErrorIs(t, db.syncVersions(
		dbVersions[:len(dbVersions)-1],
	), ErrDBReversion)
}

func TestNurseryJournalRootMissingFailsClosed(t *testing.T) {
	db := OpenForTesting(t, t.TempDir())
	require.NoError(t, kvdb.Update(db, func(tx kvdb.RwTx) error {
		return tx.DeleteTopLevelBucket(nurseryJournalBucketKey)
	}, func() {}))
	require.ErrorContains(t, initChannelDB(db.Backend),
		"nursery journal bucket absent")
	require.ErrorContains(t, db.Wipe(),
		"nursery journal bucket absent")
	require.NoError(t, kvdb.Update(db, func(tx kvdb.RwTx) error {
		return tx.DeleteTopLevelBucket(metaBucket)
	}, func() {}))
	require.ErrorContains(t, initChannelDB(db.Backend),
		"nursery journal bucket absent from nonempty backend")
}

func TestNurseryJournalRootMissingVersionFailsClosed(t *testing.T) {
	db := OpenForTesting(t, t.TempDir())
	require.NoError(t, kvdb.Update(db, func(tx kvdb.RwTx) error {
		if err := tx.DeleteTopLevelBucket(
			nurseryJournalBucketKey,
		); err != nil {
			return err
		}
		meta := tx.ReadWriteBucket(metaBucket)
		return meta.Delete(dbVersionKey)
	}, func() {}))
	require.ErrorContains(t, initChannelDB(db.Backend),
		"nursery journal bucket absent with missing DB version")
}

func TestNurseryJournalDryRunDoesNotDemote(t *testing.T) {
	db := OpenForTesting(t, t.TempDir())
	require.NoError(t, kvdb.Update(db, func(tx kvdb.RwTx) error {
		if err := putNurseryProvenance(
			tx, NurseryProvenanceFresh,
		); err != nil {
			return err
		}
		return putMeta(&Meta{
			DbVersionNumber: NurseryProvenanceVersion,
		}, tx)
	}, func() {}))
	db.dryRun = true
	require.ErrorIs(t, db.syncVersions(dbVersions), ErrDryRunMigrationOK)
	db.dryRun = false
	testNurseryProvenanceMode(t, db, NurseryProvenanceFresh)
	meta, err := db.FetchMeta()
	require.NoError(t, err)
	require.Equal(t, NurseryProvenanceVersion, meta.DbVersionNumber)
	require.NoError(t, db.syncVersions(dbVersions))
	testNurseryProvenanceMode(t, db, NurseryProvenanceLegacy)
}

func TestNurseryJournalMissingMetadataDemotesFresh(t *testing.T) {
	db := OpenForTesting(t, t.TempDir())
	require.NoError(t, kvdb.Update(db, func(tx kvdb.RwTx) error {
		if err := putNurseryProvenance(
			tx, NurseryProvenanceFresh,
		); err != nil {
			return err
		}
		return tx.DeleteTopLevelBucket(metaBucket)
	}, func() {}))
	require.NoError(t, initChannelDB(db.Backend))
	testNurseryProvenanceMode(t, db, NurseryProvenanceLegacy)
}

func TestNurseryProvenanceMissingMetadataIsLegacy(t *testing.T) {
	db := OpenForTesting(t, t.TempDir())
	require.NoError(t, kvdb.Update(db, func(tx kvdb.RwTx) error {
		if err := tx.DeleteTopLevelBucket(
			nurseryProvenanceBucketKey,
		); err != nil {
			return err
		}
		return tx.DeleteTopLevelBucket(metaBucket)
	}, func() {}))
	require.NoError(t, initChannelDB(db.Backend))
	testNurseryProvenanceMode(t, db, NurseryProvenanceLegacy)
}

func TestNurseryProvenanceMissingVersionRecoversLegacy(t *testing.T) {
	db := OpenForTesting(t, t.TempDir())
	require.NoError(t, kvdb.Update(db, func(tx kvdb.RwTx) error {
		if err := tx.DeleteTopLevelBucket(
			nurseryProvenanceBucketKey,
		); err != nil {
			return err
		}
		meta := tx.ReadWriteBucket(metaBucket)
		return meta.Delete(dbVersionKey)
	}, func() {}))
	require.NoError(t, initChannelDB(db.Backend))
	require.NoError(t, db.syncVersions(dbVersions))
	testNurseryProvenanceMode(t, db, NurseryProvenanceLegacy)
	meta, err := db.FetchMeta()
	require.NoError(t, err)
	require.Equal(t, NurseryJournalRootVersion, meta.DbVersionNumber)
}

func TestNurseryProvenanceVersionedCorruption(t *testing.T) {
	for _, test := range []struct {
		name          string
		mutate        func(kvdb.RwTx) error
		wipeCanDemote bool
	}{
		{"missing", func(tx kvdb.RwTx) error {
			return tx.DeleteTopLevelBucket(
				nurseryProvenanceBucketKey,
			)
		}, false},
		{"unknown", func(tx kvdb.RwTx) error {
			bucket := tx.ReadWriteBucket(
				nurseryProvenanceBucketKey,
			)
			return bucket.Put(nurseryProvenanceModeKey, []byte{99})
		}, false},
		{"v37 fresh", func(tx kvdb.RwTx) error {
			return putNurseryProvenance(
				tx, NurseryProvenanceFresh,
			)
		}, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			db := OpenForTesting(t, t.TempDir())
			require.NoError(t, kvdb.Update(db,
				test.mutate, func() {},
			))
			require.Error(t, initChannelDB(db.Backend))
			if test.wipeCanDemote {
				require.NoError(t, db.Wipe())
				testNurseryProvenanceMode(
					t, db, NurseryProvenanceLegacy,
				)
			} else {
				require.Error(t, db.Wipe())
			}
		})
	}
}

func TestNurseryProvenanceDryRunRollsBack(t *testing.T) {
	db := OpenForTesting(t, t.TempDir())
	require.NoError(t, kvdb.Update(db, func(tx kvdb.RwTx) error {
		if err := tx.DeleteTopLevelBucket(
			nurseryProvenanceBucketKey,
		); err != nil {
			return err
		}
		return putMeta(&Meta{DbVersionNumber: 35}, tx)
	}, func() {}))
	db.dryRun = true
	require.True(t, errors.Is(
		db.syncVersions(dbVersions), ErrDryRunMigrationOK,
	))
	db.dryRun = false
	meta, err := db.FetchMeta()
	require.NoError(t, err)
	require.Equal(t, uint32(35), meta.DbVersionNumber)
	require.NoError(t, kvdb.View(db, func(tx kvdb.RTx) error {
		require.Nil(t, tx.ReadBucket(nurseryProvenanceBucketKey))
		return nil
	}, func() {}))
	require.NoError(t, db.syncVersions(dbVersions))
	testNurseryProvenanceMode(t, db, NurseryProvenanceLegacy)
}
