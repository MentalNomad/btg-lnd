package channeldb

import (
	"fmt"

	"github.com/lightningnetwork/lnd/kvdb"
)

// NurseryProvenanceVersion is the mandatory channel DB version that prevents
// older binaries from ignoring nursery admission provenance.
const NurseryProvenanceVersion uint32 = 36

// NurseryJournalVersion prevents an older binary from publishing sweeps
// without the prepublication journal. Version 36 could already offer outputs
// without a complete marker history, so it cannot retain a Fresh claim.
const NurseryJournalVersion uint32 = 37

// NurseryJournalRootVersion makes the journal bucket mandatory before wallet
// startup so missing publication evidence cannot be silently recreated.
const NurseryJournalRootVersion uint32 = 38

// SweepPublishIntentBucketName is shared with the Sweeper journal store.
const SweepPublishIntentBucketName = "sweeper-publish-intents"

// NurseryProvenanceMode describes whether this channel DB can establish a
// never-offered nursery history from its first use. Legacy is permanent for
// databases opened by an earlier schema or wiped after use. The current
// journal epoch is always Legacy until live admission tracking is complete.
type NurseryProvenanceMode byte

const (
	NurseryProvenanceLegacy NurseryProvenanceMode = 1
	NurseryProvenanceFresh  NurseryProvenanceMode = 2
)

var (
	nurseryProvenanceBucketKey = []byte("btg-nursery-provenance")
	nurseryProvenanceModeKey   = []byte("mode")
	nurseryJournalBucketKey    = []byte(SweepPublishIntentBucketName)
)

// FetchNurseryProvenance rejects a missing or unknown mode. Absence is never
// evidence that a database is fresh after initialization.
func FetchNurseryProvenance(tx kvdb.RTx) (NurseryProvenanceMode, error) {
	bucket := tx.ReadBucket(nurseryProvenanceBucketKey)
	if bucket == nil {
		return 0, fmt.Errorf("nursery provenance bucket absent")
	}
	value := bucket.Get(nurseryProvenanceModeKey)
	if len(value) != 1 {
		return 0, fmt.Errorf("invalid nursery provenance mode length")
	}
	mode := NurseryProvenanceMode(value[0])
	switch mode {
	case NurseryProvenanceLegacy, NurseryProvenanceFresh:
		return mode, nil
	default:
		return 0, fmt.Errorf("unknown nursery provenance mode %d", mode)
	}
}

func putNurseryProvenance(tx kvdb.RwTx,
	mode NurseryProvenanceMode) error {

	if mode != NurseryProvenanceLegacy && mode != NurseryProvenanceFresh {
		return fmt.Errorf("invalid nursery provenance mode %d", mode)
	}
	bucket, err := tx.CreateTopLevelBucket(nurseryProvenanceBucketKey)
	if err != nil {
		return err
	}
	return bucket.Put(nurseryProvenanceModeKey, []byte{byte(mode)})
}

// migrateNurseryProvenance marks all pre-version-36 databases Legacy. It is
// committed in the same transaction as the mandatory DB version update.
func migrateNurseryProvenance(tx kvdb.RwTx) error {
	return putNurseryProvenance(tx, NurseryProvenanceLegacy)
}

// migrateNurseryJournal demotes all version-36 databases, including those
// previously marked Fresh, before installing the downgrade barrier.
func migrateNurseryJournal(tx kvdb.RwTx) error {
	if _, err := FetchNurseryProvenance(tx); err != nil {
		return err
	}
	return putNurseryProvenance(tx, NurseryProvenanceLegacy)
}

// migrateNurseryJournalRoot installs the required journal bucket without
// clearing any records already written by the version-37 runtime.
func migrateNurseryJournalRoot(tx kvdb.RwTx) error {
	mode, err := FetchNurseryProvenance(tx)
	if err != nil {
		return err
	}
	if mode != NurseryProvenanceLegacy {
		return fmt.Errorf("unsupported nursery provenance mode for journal root")
	}
	if tx.ReadWriteBucket(nurseryJournalBucketKey) != nil {
		return nil
	}
	_, err = tx.CreateTopLevelBucket(nurseryJournalBucketKey)
	return err
}
