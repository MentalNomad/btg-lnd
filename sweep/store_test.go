package sweep

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/wire"
	"github.com/lightningnetwork/lnd/channeldb"
	"github.com/lightningnetwork/lnd/kvdb"
	"github.com/stretchr/testify/require"
)

// TestStore asserts that the store persists the presented data to disk and is
// able to retrieve it again.
func TestStore(t *testing.T) {
	// Create new store.
	cdb, err := channeldb.MakeTestDB(t)
	require.NoError(t, err)

	var chain chainhash.Hash
	store, err := NewSweeperStore(cdb, &chain)
	require.NoError(t, err)

	// Notify publication of tx1
	tx1 := wire.MsgTx{}
	tx1.AddTxIn(&wire.TxIn{
		PreviousOutPoint: wire.OutPoint{
			Index: 1,
		},
	})

	tr1 := &TxRecord{
		Txid: tx1.TxHash(),
	}

	err = store.StoreTx(tr1)
	require.NoError(t, err)

	// Notify publication of tx2
	tx2 := wire.MsgTx{}
	tx2.AddTxIn(&wire.TxIn{
		PreviousOutPoint: wire.OutPoint{
			Index: 2,
		},
	})

	tr2 := &TxRecord{
		Txid: tx2.TxHash(),
	}

	err = store.StoreTx(tr2)
	require.NoError(t, err)

	// Recreate the sweeper store
	store, err = NewSweeperStore(cdb, &chain)
	require.NoError(t, err)

	// Assert that both txes are recognized as our own.
	ours := store.IsOurTx(tx1.TxHash())
	require.True(t, ours, "expected tx to be ours")

	ours = store.IsOurTx(tx2.TxHash())
	require.True(t, ours, "expected tx to be ours")

	// An different hash should be reported as not being ours.
	var unknownHash chainhash.Hash
	ours = store.IsOurTx(unknownHash)
	require.False(t, ours, "expected tx to not be ours")

	txns, err := store.ListSweeps()
	require.NoError(t, err, "unexpected error")

	// Create a map containing the sweeps we expect to be returned by list
	// sweeps.
	expected := map[chainhash.Hash]bool{
		tx1.TxHash(): true,
		tx2.TxHash(): true,
	}
	require.Len(t, txns, len(expected))

	for _, tx := range txns {
		_, ok := expected[tx]
		require.Truef(t, ok, "unexpected txid returned: %v", tx)
	}
}

// TestPublishIntentInTx verifies that publication intent shares the caller's
// commit or rollback with the generation state it was validated against.
func TestPublishIntentInTx(t *testing.T) {
	cdb := channeldb.OpenForTesting(t, t.TempDir())
	var chain chainhash.Hash
	store, err := NewSweeperStore(cdb, &chain)
	require.NoError(t, err)

	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{
		PreviousOutPoint: wire.OutPoint{Index: 1},
		Witness:          wire.TxWitness{[]byte{1}},
	})
	tx.AddTxOut(&wire.TxOut{Value: 1000, PkScript: []byte{0x51}})
	markerBucket := []byte("test-sweep-generation-atomicity")
	markerKey := []byte("kid")
	require.NoError(t, kvdb.Update(cdb, func(dbtx kvdb.RwTx) error {
		_, err := dbtx.CreateTopLevelBucket(markerBucket)
		return err
	}, func() {}))

	aborted := errors.New("generation validation failed")
	err = kvdb.Update(cdb, func(dbtx kvdb.RwTx) error {
		bucket := dbtx.ReadWriteBucket(markerBucket)
		if err := bucket.Put(markerKey, []byte("rejected")); err != nil {
			return err
		}
		if err := RecordPublishIntentInTx(dbtx, tx); err != nil {
			return err
		}
		return aborted
	}, func() {})
	require.ErrorIs(t, err, aborted)
	_, err = store.GetPublishIntent(tx.TxHash())
	require.ErrorIs(t, err, ErrPublishIntentNotFound)
	require.NoError(t, kvdb.View(cdb, func(dbtx kvdb.RTx) error {
		require.Nil(t, dbtx.ReadBucket(markerBucket).Get(markerKey))
		return nil
	}, func() {}))

	require.NoError(t, kvdb.Update(cdb, func(dbtx kvdb.RwTx) error {
		bucket := dbtx.ReadWriteBucket(markerBucket)
		if err := bucket.Put(markerKey, []byte("accepted")); err != nil {
			return err
		}
		return RecordPublishIntentInTx(dbtx, tx)
	}, func() {}))
	_, err = store.GetPublishIntent(tx.TxHash())
	require.NoError(t, err)

	// Changing witness bytes preserves the txid but must not replace the
	// recorded bytes or change the marker in the same attempted commit.
	conflict := tx.Copy()
	conflict.TxIn[0].Witness = wire.TxWitness{[]byte{2}}
	require.Equal(t, tx.TxHash(), conflict.TxHash())
	err = kvdb.Update(cdb, func(dbtx kvdb.RwTx) error {
		bucket := dbtx.ReadWriteBucket(markerBucket)
		if err := bucket.Put(markerKey, []byte("replacement")); err != nil {
			return err
		}
		return RecordPublishIntentInTx(dbtx, conflict)
	}, func() {})
	require.ErrorIs(t, err, ErrPublishIntentConflict)
	require.NoError(t, kvdb.View(cdb, func(dbtx kvdb.RTx) error {
		require.Equal(t, []byte("accepted"),
			dbtx.ReadBucket(markerBucket).Get(markerKey))
		return nil
	}, func() {}))
	require.NoError(t, CheckPublishIntentJournal(cdb))
}

// TestLinkedPublishIntentJournal verifies that a mixed sweep batch retains
// each nursery generation through a crash/reopen and a replacement attempt.
func TestLinkedPublishIntentJournal(t *testing.T) {
	cdb := channeldb.OpenForTesting(t, t.TempDir())
	tx := wire.NewMsgTx(2)
	first := wire.OutPoint{Hash: chainhash.Hash{1}, Index: 2}
	second := wire.OutPoint{Hash: chainhash.Hash{2}, Index: 3}
	walletInput := wire.OutPoint{Hash: chainhash.Hash{3}, Index: 4}
	for _, op := range []wire.OutPoint{first, second, walletInput} {
		tx.AddTxIn(&wire.TxIn{PreviousOutPoint: op,
			Witness: wire.TxWitness{[]byte{1}}})
	}
	tx.AddTxOut(&wire.TxOut{Value: 1000, PkScript: []byte{0x51}})
	admissions := []NurseryAdmission{
		{OutPoint: second, Generation: chainhash.Hash{8},
			Token: chainhash.Hash{9}},
		{OutPoint: first, Generation: chainhash.Hash{6},
			Token: chainhash.Hash{7}},
	}
	write := func(txn *wire.MsgTx, tags []NurseryAdmission) error {
		return kvdb.Update(cdb, func(dbtx kvdb.RwTx) error {
			return RecordLinkedPublishIntentInTx(dbtx, txn, tags)
		}, func() {})
	}
	require.NoError(t, write(tx, admissions))
	require.NoError(t, write(tx, []NurseryAdmission{
		admissions[1], admissions[0],
	}))
	require.NoError(t, CheckPublishIntentJournal(cdb))

	path := cdb.Path()
	require.NoError(t, cdb.Close())
	cdb = channeldb.OpenForTesting(t, path)
	record, err := FetchPublishIntentRecord(cdb, tx.TxHash())
	require.NoError(t, err)
	var originalBytes, recordedBytes bytes.Buffer
	require.NoError(t, tx.Serialize(&originalBytes))
	require.NoError(t, record.Tx.Serialize(&recordedBytes))
	require.Equal(t, originalBytes.Bytes(), recordedBytes.Bytes())
	require.Equal(t, []NurseryAdmission{
		admissions[1], admissions[0],
	}, record.NurseryAdmissions)

	replacement := tx.Copy()
	replacement.LockTime = 1
	require.NoError(t, write(replacement, admissions))
	_, err = FetchPublishIntentRecord(cdb, tx.TxHash())
	require.NoError(t, err)
	_, err = FetchPublishIntentRecord(cdb, replacement.TxHash())
	require.NoError(t, err)
	require.NoError(t, CheckPublishIntentJournal(cdb))

	changed := append([]NurseryAdmission(nil), admissions...)
	changed[0].Generation = chainhash.Hash{10}
	require.ErrorIs(t, write(tx, changed), ErrPublishIntentConflict)
	badWitness := tx.Copy()
	badWitness.TxIn[0].Witness = wire.TxWitness{[]byte{2}}
	require.Equal(t, tx.TxHash(), badWitness.TxHash())
	require.ErrorIs(t, write(badWitness, admissions),
		ErrPublishIntentConflict)
	require.ErrorIs(t, write(tx, []NurseryAdmission{
		admissions[0], admissions[0],
	}), ErrPublishIntentConflict)
	require.ErrorIs(t, write(tx, []NurseryAdmission{{
		OutPoint:   wire.OutPoint{Index: 99},
		Generation: chainhash.Hash{6}, Token: chainhash.Hash{7},
	}}), ErrPublishIntentConflict)
	require.NoError(t, CheckPublishIntentJournal(cdb))
}

// TestLinkedPublishIntentTamper verifies that a recomputed checksum cannot
// make a link to an absent signed input pass the startup scan.
func TestLinkedPublishIntentTamper(t *testing.T) {
	cdb := channeldb.OpenForTesting(t, t.TempDir())
	tx := wire.NewMsgTx(2)
	op := wire.OutPoint{Hash: chainhash.Hash{1}, Index: 2}
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: op})
	tx.AddTxOut(&wire.TxOut{Value: 1000, PkScript: []byte{0x51}})
	txid := tx.TxHash()
	require.NoError(t, kvdb.Update(cdb, func(dbtx kvdb.RwTx) error {
		return RecordLinkedPublishIntentInTx(dbtx, tx,
			[]NurseryAdmission{{OutPoint: op,
				Generation: chainhash.Hash{6},
				Token:      chainhash.Hash{7}}})
	}, func() {}))
	require.NoError(t, kvdb.Update(cdb, func(dbtx kvdb.RwTx) error {
		bucket := dbtx.ReadWriteBucket(publishIntentBucketKey)
		value := append([]byte(nil), bucket.Get(txid[:])...)
		value[1+sha256.Size+4] ^= 1
		digest := sha256.Sum256(value[1+sha256.Size:])
		copy(value[1:1+sha256.Size], digest[:])
		return bucket.Put(txid[:], value)
	}, func() {}))
	_, err := FetchPublishIntentRecord(cdb, txid)
	require.ErrorIs(t, err, ErrPublishIntentConflict)
	require.ErrorIs(t, CheckPublishIntentJournal(cdb),
		ErrPublishIntentConflict)
}

// TestLinkedPublishIntentMalformedEnvelope rejects oversized and reordered
// records before startup can mistake them for complete batch provenance.
func TestLinkedPublishIntentMalformedEnvelope(t *testing.T) {
	tx := wire.NewMsgTx(2)
	first := wire.OutPoint{Hash: chainhash.Hash{1}, Index: 2}
	second := wire.OutPoint{Hash: chainhash.Hash{2}, Index: 3}
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: first})
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: second})
	tx.AddTxOut(&wire.TxOut{Value: 1000, PkScript: []byte{0x51}})
	value, txid, err := encodePublishIntent(tx, []NurseryAdmission{
		{OutPoint: first, Generation: chainhash.Hash{6},
			Token: chainhash.Hash{7}},
		{OutPoint: second, Generation: chainhash.Hash{8},
			Token: chainhash.Hash{9}},
	})
	require.NoError(t, err)
	const linkSize = 36 + 2*chainhash.HashSize
	linksStart := 1 + sha256.Size + 4
	resign := func(record []byte) {
		digest := sha256.Sum256(record[1+sha256.Size:])
		copy(record[1:1+sha256.Size], digest[:])
	}

	wrongCount := append([]byte(nil), value...)
	byteOrder.PutUint32(wrongCount[1+sha256.Size:], 3)
	resign(wrongCount)
	_, err = decodePublishIntentRecord(txid, wrongCount)
	require.Error(t, err)

	unsorted := append([]byte(nil), value...)
	firstLink := append([]byte(nil),
		unsorted[linksStart:linksStart+linkSize]...)
	copy(unsorted[linksStart:linksStart+linkSize],
		unsorted[linksStart+linkSize:linksStart+2*linkSize])
	copy(unsorted[linksStart+linkSize:linksStart+2*linkSize], firstLink)
	resign(unsorted)
	_, err = decodePublishIntentRecord(txid, unsorted)
	require.ErrorIs(t, err, ErrPublishIntentConflict)

	for _, test := range []struct {
		version byte
		size    int
	}{
		{publishIntentVersion, 1 + sha256.Size + wire.MaxBlockPayload + 1},
		{linkedIntentVersion, maxLinkedIntentSize + 1},
	} {
		oversized := make([]byte, test.size)
		oversized[0] = test.version
		_, err = decodePublishIntentRecord(txid, oversized)
		require.ErrorIs(t, err, ErrPublishIntentConflict)
	}

	// The database fetch path checks the envelope before copying the value.
	cdb := channeldb.OpenForTesting(t, t.TempDir())
	oversized := make([]byte, maxLinkedIntentSize+1)
	oversized[0] = linkedIntentVersion
	require.NoError(t, kvdb.Update(cdb, func(dbtx kvdb.RwTx) error {
		bucket := dbtx.ReadWriteBucket(publishIntentBucketKey)
		return bucket.Put(txid[:], oversized)
	}, func() {}))
	_, err = FetchPublishIntentRecord(cdb, txid)
	require.ErrorIs(t, err, ErrPublishIntentConflict)
	require.ErrorIs(t, CheckPublishIntentJournal(cdb),
		ErrPublishIntentConflict)
}

// TestPublishIntentJournal checks the durable prepublication boundary without
// relying on the later success/status record, including the old-store upgrade.
func TestPublishIntentJournal(t *testing.T) {
	cdb := channeldb.OpenForTesting(t, t.TempDir())
	var chain chainhash.Hash
	store, err := NewSweeperStore(cdb, &chain)
	require.NoError(t, err)

	// A missing journal cannot be repaired by the store constructor.
	require.NoError(t, kvdb.Update(cdb, func(tx kvdb.RwTx) error {
		return tx.DeleteTopLevelBucket(publishIntentBucketKey)
	}, func() {}))
	require.ErrorIs(t, CheckPublishIntentJournal(cdb),
		errNoPublishIntentBucket)
	_, err = NewSweeperStore(cdb, &chain)
	require.ErrorIs(t, err, errNoPublishIntentBucket)

	// The channel DB version migration owns the v37-to-v38 upgrade.
	require.NoError(t, cdb.PutMeta(&channeldb.Meta{
		DbVersionNumber: channeldb.NurseryJournalVersion,
	}))
	upgradePath := cdb.Path()
	require.NoError(t, cdb.Close())
	cdb = channeldb.OpenForTesting(t, upgradePath)
	store, err = NewSweeperStore(cdb, &chain)
	require.NoError(t, err)

	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{
		PreviousOutPoint: wire.OutPoint{Index: 1},
		Witness:          wire.TxWitness{[]byte{2}},
	})
	tx.AddTxOut(&wire.TxOut{Value: 1000, PkScript: []byte{0x51}})
	require.NoError(t, store.RecordPublishIntent(tx))
	require.NoError(t, store.RecordPublishIntent(tx))
	require.NoError(t, CheckPublishIntentJournal(cdb))
	_, err = store.GetTx(tx.TxHash())
	require.ErrorIs(t, err, ErrTxNotFound)

	// Reopening after an intent-only crash still exposes the exact signed tx.
	path := cdb.Path()
	require.NoError(t, cdb.Close())
	cdb = channeldb.OpenForTesting(t, path)
	store, err = NewSweeperStore(cdb, &chain)
	require.NoError(t, err)
	recorded, err := store.GetPublishIntent(tx.TxHash())
	require.NoError(t, err)
	var originalBytes, recordedBytes bytes.Buffer
	require.NoError(t, tx.Serialize(&originalBytes))
	require.NoError(t, recorded.Serialize(&recordedBytes))
	require.Equal(t, originalBytes.Bytes(), recordedBytes.Bytes())
	require.NoError(t, CheckPublishIntentJournal(cdb))

	// Witness bytes are excluded from txid but cannot rewrite the journal.
	conflict := tx.Copy()
	conflict.TxIn[0].Witness = wire.TxWitness{[]byte{1}}
	require.Equal(t, tx.TxHash(), conflict.TxHash())
	require.ErrorIs(t, store.RecordPublishIntent(conflict),
		ErrPublishIntentConflict)

	// A replacement receives a distinct durable entry. Deleting an old
	// published-status record does not erase its prepublication evidence.
	replacement := tx.Copy()
	replacement.LockTime = 1
	require.NoError(t, store.RecordPublishIntent(replacement))
	require.NoError(t, store.StoreTx(&TxRecord{Txid: tx.TxHash()}))
	require.NoError(t, store.DeleteTx(tx.TxHash()))
	_, err = store.GetPublishIntent(tx.TxHash())
	require.NoError(t, err)
	_, err = store.GetPublishIntent(replacement.TxHash())
	require.NoError(t, err)
	require.NoError(t, CheckPublishIntentJournal(cdb))

	// An unexpected key cannot be silently skipped by startup scanning.
	require.NoError(t, kvdb.Update(cdb, func(dbtx kvdb.RwTx) error {
		bucket := dbtx.ReadWriteBucket(publishIntentBucketKey)
		return bucket.Put([]byte{1}, []byte{1})
	}, func() {}))
	require.ErrorIs(t, CheckPublishIntentJournal(cdb),
		ErrPublishIntentConflict)
	require.NoError(t, kvdb.Update(cdb, func(dbtx kvdb.RwTx) error {
		bucket := dbtx.ReadWriteBucket(publishIntentBucketKey)
		return bucket.Delete([]byte{1})
	}, func() {}))
	require.NoError(t, CheckPublishIntentJournal(cdb))

	// An otherwise decodable record with trailing bytes is uncertain.
	txid := tx.TxHash()
	var originalValue []byte
	require.NoError(t, kvdb.View(cdb, func(dbtx kvdb.RTx) error {
		bucket := dbtx.ReadBucket(publishIntentBucketKey)
		originalValue = append([]byte(nil), bucket.Get(txid[:])...)
		return nil
	}, func() { originalValue = nil }))
	require.NoError(t, kvdb.Update(cdb, func(dbtx kvdb.RwTx) error {
		bucket := dbtx.ReadWriteBucket(publishIntentBucketKey)
		return bucket.Put(txid[:], append(originalValue, 0))
	}, func() {}))
	_, err = store.GetPublishIntent(tx.TxHash())
	require.ErrorIs(t, err, ErrPublishIntentConflict)
	require.ErrorIs(t, CheckPublishIntentJournal(cdb),
		ErrPublishIntentConflict)

	// Txid alone cannot detect witness corruption; the full-byte checksum
	// must reject it even when the changed witness has the same length.
	tampered := tx.Copy()
	tampered.TxIn[0].Witness = wire.TxWitness{[]byte{3}}
	require.Equal(t, txid, tampered.TxHash())
	var tamperedRaw bytes.Buffer
	require.NoError(t, tampered.Serialize(&tamperedRaw))
	require.Len(t, tamperedRaw.Bytes(),
		len(originalValue)-1-sha256.Size)
	corruptValue := append([]byte(nil), originalValue...)
	copy(corruptValue[1+sha256.Size:], tamperedRaw.Bytes())
	require.NoError(t, kvdb.Update(cdb, func(dbtx kvdb.RwTx) error {
		bucket := dbtx.ReadWriteBucket(publishIntentBucketKey)
		return bucket.Put(txid[:], corruptValue)
	}, func() {}))
	_, err = store.GetPublishIntent(txid)
	require.ErrorIs(t, err, ErrPublishIntentConflict)
	require.ErrorIs(t, CheckPublishIntentJournal(cdb),
		ErrPublishIntentConflict)
}

// TestTxRecord asserts that the serializeTxRecord and deserializeTxRecord
// behave as expected.
func TestTxRecord(t *testing.T) {
	t.Parallel()

	// Create a testing record.
	//
	// NOTE: Txid is omitted because it is not serialized.
	tr := &TxRecord{
		FeeRate:   1000,
		Fee:       10000,
		Published: true,
	}

	var b bytes.Buffer

	// Assert we can serialize the record.
	err := serializeTxRecord(&b, tr)
	require.NoError(t, err)

	// Assert we can deserialize the record.
	result, err := deserializeTxRecord(&b)
	require.NoError(t, err)

	// Assert the deserialized record is equal to the original.
	require.Equal(t, tr, result)
}

// TestGetTx asserts that the GetTx method behaves as expected.
func TestGetTx(t *testing.T) {
	t.Parallel()

	cdb, err := channeldb.MakeTestDB(t)
	require.NoError(t, err)

	// Create a testing store.
	chain := chainhash.Hash{}
	store, err := NewSweeperStore(cdb, &chain)
	require.NoError(t, err)

	// Create a testing record.
	txid := chainhash.Hash{1, 2, 3}
	tr := &TxRecord{
		Txid:      txid,
		FeeRate:   1000,
		Fee:       10000,
		Published: true,
	}

	// Assert we can store this tx record.
	err = store.StoreTx(tr)
	require.NoError(t, err)

	// Assert we can query the tx record.
	result, err := store.GetTx(txid)
	require.NoError(t, err)
	require.Equal(t, tr, result)

	// Assert we get an error when querying a non-existing tx.
	_, err = store.GetTx(chainhash.Hash{4, 5, 6})
	require.ErrorIs(t, ErrTxNotFound, err)
}

// TestGetTxCompatible asserts that when there's old tx record data in the
// database it can be successfully queried.
func TestGetTxCompatible(t *testing.T) {
	t.Parallel()

	cdb, err := channeldb.MakeTestDB(t)
	require.NoError(t, err)

	// Create a testing store.
	chain := chainhash.Hash{}
	store, err := NewSweeperStore(cdb, &chain)
	require.NoError(t, err)

	// Create a testing txid.
	txid := chainhash.Hash{0, 1, 2, 3}

	// Create a record using the old format "hash -> empty byte slice".
	err = kvdb.Update(cdb, func(tx kvdb.RwTx) error {
		txHashesBucket := tx.ReadWriteBucket(txHashesBucketKey)
		return txHashesBucket.Put(txid[:], []byte{})
	}, func() {})
	require.NoError(t, err)

	// Assert we can query the tx record.
	result, err := store.GetTx(txid)
	require.NoError(t, err)
	require.Equal(t, txid, result.Txid)

	// Assert the Published field is true.
	require.True(t, result.Published)
}

// TestDeleteTx asserts that the DeleteTx method behaves as expected.
func TestDeleteTx(t *testing.T) {
	t.Parallel()

	cdb, err := channeldb.MakeTestDB(t)
	require.NoError(t, err)

	// Create a testing store.
	chain := chainhash.Hash{}
	store, err := NewSweeperStore(cdb, &chain)
	require.NoError(t, err)

	// Create a testing record.
	txid := chainhash.Hash{1, 2, 3}
	tr := &TxRecord{
		Txid:      txid,
		FeeRate:   1000,
		Fee:       10000,
		Published: true,
	}

	// Assert we can store this tx record.
	err = store.StoreTx(tr)
	require.NoError(t, err)

	// Assert we can delete the tx record.
	err = store.DeleteTx(txid)
	require.NoError(t, err)

	// Query it again should give us an error.
	_, err = store.GetTx(txid)
	require.ErrorIs(t, ErrTxNotFound, err)

	// Assert deleting a non-existing tx doesn't return an error.
	err = store.DeleteTx(chainhash.Hash{4, 5, 6})
	require.NoError(t, err)
}
