package sweep

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sort"

	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/wire"
	"github.com/lightningnetwork/lnd/channeldb"
	"github.com/lightningnetwork/lnd/kvdb"
	"github.com/lightningnetwork/lnd/tlv"
)

var (
	// txHashesBucketKey is the key that points to a bucket containing the
	// hashes of all sweep txes that were published successfully.
	//
	// maps: txHash -> TxRecord
	txHashesBucketKey = []byte("sweeper-tx-hashes")

	// publishIntentBucketKey holds the exact signed transaction before any
	// publisher or wallet broadcast side effect. Old RBF attempts remain.
	publishIntentBucketKey      = []byte(channeldb.SweepPublishIntentBucketName)
	publishIntentVersion   byte = 1
	linkedIntentVersion    byte = 2

	// utxnChainPrefix is the bucket prefix for nursery buckets.
	utxnChainPrefix = []byte("utxn")

	// utxnHeightIndexKey is the sub bucket where the nursery stores the
	// height index.
	utxnHeightIndexKey = []byte("height-index")

	// utxnFinalizedKndrTxnKey is a static key that can be used to locate
	// the nursery finalized kindergarten sweep txn.
	utxnFinalizedKndrTxnKey = []byte("finalized-kndr-txn")

	byteOrder = binary.BigEndian

	// A serialized transaction input occupies at least 41 bytes (outpoint,
	// empty script length, sequence). A linked journal can have no more
	// admissions than inputs in its bounded transaction.
	maxLinkedAdmissions = wire.MaxBlockPayload / 41
	maxLinkedIntentSize = 1 + sha256.Size + 4 + wire.MaxBlockPayload +
		maxLinkedAdmissions*(36+2*chainhash.HashSize)

	errNoTxHashesBucket      = errors.New("tx hashes bucket does not exist")
	errNoPublishIntentBucket = errors.New("publish intent bucket does not exist")

	// ErrPublishIntentConflict rejects a different transaction serialization
	// for a txid already recorded as possibly exposed to the network.
	ErrPublishIntentConflict = errors.New("conflicting sweep publish intent")

	// ErrPublishIntentNotFound means no prepublication transaction was stored.
	ErrPublishIntentNotFound = errors.New("sweep publish intent not found")

	// ErrTxNotFound is returned when querying using a txid that's not
	// found in our db.
	ErrTxNotFound = errors.New("tx not found")
)

// TxRecord specifies a record of a tx that's stored in the database.
type TxRecord struct {
	// Txid is the sweeping tx's txid, which is used as the key to store
	// the following values.
	Txid chainhash.Hash

	// FeeRate is the fee rate of the sweeping tx, unit is sats/kw.
	FeeRate uint64

	// Fee is the fee of the sweeping tx, unit is sat.
	Fee uint64

	// Published indicates whether the tx has been published.
	Published bool
}

// toTlvStream converts TxRecord into a tlv representation.
func (t *TxRecord) toTlvStream() (*tlv.Stream, error) {
	const (
		// A set of tlv type definitions used to serialize TxRecord.
		// We define it here instead of the head of the file to avoid
		// naming conflicts.
		//
		// NOTE: A migration should be added whenever the existing type
		// changes.
		//
		// NOTE: Txid is stored as the key, so it's not included here.
		feeRateType tlv.Type = 0
		feeType     tlv.Type = 1
		boolType    tlv.Type = 2
	)

	return tlv.NewStream(
		tlv.MakeBigSizeRecord(feeRateType, &t.FeeRate),
		tlv.MakeBigSizeRecord(feeType, &t.Fee),
		tlv.MakePrimitiveRecord(boolType, &t.Published),
	)
}

// serializeTxRecord serializes a TxRecord based on tlv format.
func serializeTxRecord(w io.Writer, tx *TxRecord) error {
	// Create the tlv stream.
	tlvStream, err := tx.toTlvStream()
	if err != nil {
		return err
	}

	// Encode the tlv stream.
	var buf bytes.Buffer
	if err := tlvStream.Encode(&buf); err != nil {
		return err
	}

	// Write the tlv stream.
	if _, err = w.Write(buf.Bytes()); err != nil {
		return err
	}

	return nil
}

// deserializeTxRecord deserializes a TxRecord based on tlv format.
func deserializeTxRecord(r io.Reader) (*TxRecord, error) {
	var tx TxRecord

	// Create the tlv stream.
	tlvStream, err := tx.toTlvStream()
	if err != nil {
		return nil, err
	}

	if err := tlvStream.Decode(r); err != nil {
		return nil, err
	}

	return &tx, nil
}

// SweeperStore stores published txes.
type SweeperStore interface {
	// IsOurTx determines whether a tx is published by us, based on its
	// hash.
	IsOurTx(hash chainhash.Hash) bool

	// StoreTx stores a tx hash we are about to publish.
	StoreTx(*TxRecord) error

	// RecordPublishIntent durably stores the exact signed transaction before
	// the publisher may expose it to the wallet or network.
	RecordPublishIntent(*wire.MsgTx) error

	// GetPublishIntent returns a previously recorded exact transaction.
	GetPublishIntent(chainhash.Hash) (*wire.MsgTx, error)

	// ListSweeps lists all the sweeps we have successfully published.
	ListSweeps() ([]chainhash.Hash, error)

	// GetTx queries the database to find the tx that matches the given
	// txid. Returns ErrTxNotFound if it cannot be found.
	GetTx(hash chainhash.Hash) (*TxRecord, error)

	// DeleteTx removes a tx specified by the hash from the store.
	DeleteTx(hash chainhash.Hash) error
}

type sweeperStore struct {
	db kvdb.Backend
}

// NewSweeperStore returns a new store instance.
func NewSweeperStore(db kvdb.Backend, chainHash *chainhash.Hash) (
	SweeperStore, error) {

	err := kvdb.Update(db, func(tx kvdb.RwTx) error {
		if tx.ReadWriteBucket(txHashesBucketKey) == nil {
			txHashesBucket, err := tx.CreateTopLevelBucket(
				txHashesBucketKey,
			)
			if err != nil {
				return err
			}

			// Use non-existence of tx hashes bucket as a signal to
			// migrate nursery finalized txes.
			if err := migrateTxHashes(
				tx, txHashesBucket, chainHash,
			); err != nil {
				return err
			}
		}
		if tx.ReadWriteBucket(publishIntentBucketKey) == nil {
			return errNoPublishIntentBucket
		}
		return nil
	}, func() {})
	if err != nil {
		return nil, err
	}

	return &sweeperStore{
		db: db,
	}, nil
}

// RecordPublishIntent commits the exact signed transaction before any
// external publication. The full serialization preserves witness bytes and
// actual batch inputs; a later RBF attempt receives a separate txid entry.
func (s *sweeperStore) RecordPublishIntent(txn *wire.MsgTx) error {
	return kvdb.Update(s.db, func(tx kvdb.RwTx) error {
		return RecordPublishIntentInTx(tx, txn)
	}, func() {})
}

// RecordPublishIntentInTx records one unlinked version-one transaction inside
// the caller's channel DB write transaction. It cannot retain nursery
// generation identity; tagged sweeps must use RecordLinkedPublishIntentInTx.
// A successful return is not durable until the caller commits.
func RecordPublishIntentInTx(dbtx kvdb.RwTx, txn *wire.MsgTx) error {
	value, txid, err := encodePublishIntent(txn, nil)
	if err != nil {
		return err
	}
	return putPublishIntent(dbtx, txid, value)
}

// RecordLinkedPublishIntentInTx writes a signed transaction and its complete
// declared nursery admission set in the caller's channel DB transaction.
// The caller must first validate every live nursery marker in this same
// transaction and must commit before any network publication.
func RecordLinkedPublishIntentInTx(dbtx kvdb.RwTx, txn *wire.MsgTx,
	admissions []NurseryAdmission) error {

	if len(admissions) == 0 {
		return errors.New("linked sweep intent needs nursery admissions")
	}
	value, txid, err := encodePublishIntent(txn, admissions)
	if err != nil {
		return err
	}
	return putPublishIntent(dbtx, txid, value)
}

func encodePublishIntent(txn *wire.MsgTx,
	admissions []NurseryAdmission) ([]byte, chainhash.Hash, error) {

	var zero chainhash.Hash
	if txn == nil || len(txn.TxIn) == 0 {
		return nil, zero, errors.New("invalid sweep publish intent transaction")
	}
	var encoded bytes.Buffer
	if err := txn.Serialize(&encoded); err != nil {
		return nil, zero, err
	}
	if encoded.Len() == 0 || encoded.Len() > wire.MaxBlockPayload {
		return nil, zero, errors.New("invalid sweep publish intent size")
	}
	if len(admissions) == 0 {
		digest := sha256.Sum256(encoded.Bytes())
		value := make([]byte, 1+sha256.Size+encoded.Len())
		value[0] = publishIntentVersion
		copy(value[1:1+sha256.Size], digest[:])
		copy(value[1+sha256.Size:], encoded.Bytes())
		return value, txn.TxHash(), nil
	}

	if len(admissions) > len(txn.TxIn) {
		return nil, zero, ErrPublishIntentConflict
	}
	ordered := append([]NurseryAdmission(nil), admissions...)
	sort.Slice(ordered, func(i, j int) bool {
		a, b := admissionOutpointKey(ordered[i].OutPoint),
			admissionOutpointKey(ordered[j].OutPoint)
		return bytes.Compare(a[:], b[:]) < 0
	})
	seenInputs := make(map[wire.OutPoint]int, len(txn.TxIn))
	for _, in := range txn.TxIn {
		seenInputs[in.PreviousOutPoint]++
	}
	const admissionSize = 36 + 2*chainhash.HashSize
	payload := make([]byte, 4+len(ordered)*admissionSize+encoded.Len())
	byteOrder.PutUint32(payload[:4], uint32(len(ordered)))
	for i, admission := range ordered {
		if admission.Generation == zero || admission.Token == zero ||
			seenInputs[admission.OutPoint] != 1 ||
			(i > 0 && admission.OutPoint == ordered[i-1].OutPoint) {

			return nil, zero, ErrPublishIntentConflict
		}
		start := 4 + i*admissionSize
		key := admissionOutpointKey(admission.OutPoint)
		copy(payload[start:start+36], key[:])
		copy(payload[start+36:start+68], admission.Generation[:])
		copy(payload[start+68:start+admissionSize], admission.Token[:])
	}
	copy(payload[4+len(ordered)*admissionSize:], encoded.Bytes())
	digest := sha256.Sum256(payload)
	value := make([]byte, 1+sha256.Size+len(payload))
	value[0] = linkedIntentVersion
	copy(value[1:1+sha256.Size], digest[:])
	copy(value[1+sha256.Size:], payload)
	if !validPublishIntentEnvelope(value) {
		return nil, zero, ErrPublishIntentConflict
	}
	return value, txn.TxHash(), nil
}

func validPublishIntentEnvelope(value []byte) bool {
	if len(value) <= 1+sha256.Size {
		return false
	}
	switch value[0] {
	case publishIntentVersion:
		return len(value) <= 1+sha256.Size+wire.MaxBlockPayload
	case linkedIntentVersion:
		return len(value) <= maxLinkedIntentSize
	default:
		return false
	}
}

func admissionOutpointKey(op wire.OutPoint) [36]byte {
	var key [36]byte
	copy(key[:32], op.Hash[:])
	byteOrder.PutUint32(key[32:], op.Index)
	return key
}

func putPublishIntent(dbtx kvdb.RwTx, txid chainhash.Hash,
	value []byte) error {

	bucket := dbtx.ReadWriteBucket(publishIntentBucketKey)
	if bucket == nil {
		return errNoPublishIntentBucket
	}
	existing := bucket.Get(txid[:])
	if existing != nil {
		if bytes.Equal(existing, value) {
			return nil
		}
		return ErrPublishIntentConflict
	}
	return bucket.Put(txid[:], value)
}

// GetPublishIntent reads a signed transaction, including witness bytes, from
// the prepublication journal and checks that its txid matches the key.
func (s *sweeperStore) GetPublishIntent(
	txid chainhash.Hash) (*wire.MsgTx, error) {
	record, err := FetchPublishIntentRecord(s.db, txid)
	if err != nil {
		return nil, err
	}
	return record.Tx, nil
}

// PublishIntentRecord contains the exact signed transaction and the nursery
// admissions bound to it. An empty admission set identifies an old version-one
// intent with unknown nursery provenance, not proof of non-nursery origin.
type PublishIntentRecord struct {
	Tx                *wire.MsgTx
	NurseryAdmissions []NurseryAdmission
}

// FetchPublishIntentRecord reads one version-one or linked version-two record.
func FetchPublishIntentRecord(db kvdb.Backend,
	txid chainhash.Hash) (*PublishIntentRecord, error) {

	var encoded []byte
	err := kvdb.View(db, func(tx kvdb.RTx) error {
		bucket := tx.ReadBucket(publishIntentBucketKey)
		if bucket == nil {
			return errNoPublishIntentBucket
		}
		value := bucket.Get(txid[:])
		if value == nil {
			return ErrPublishIntentNotFound
		}
		if !validPublishIntentEnvelope(value) {
			return ErrPublishIntentConflict
		}
		encoded = append([]byte(nil), value...)
		return nil
	}, func() { encoded = nil })
	if err != nil {
		return nil, err
	}
	return decodePublishIntentRecord(txid, encoded)
}

// CheckPublishIntentJournal validates every recorded signed transaction in
// one read transaction. The version-38 channel DB requires this bucket
// before wallet startup; absence cannot establish historical safety.
func CheckPublishIntentJournal(db kvdb.Backend) error {
	return kvdb.View(db, func(tx kvdb.RTx) error {
		return VisitPublishIntentRecordsInTx(tx, func(_ chainhash.Hash,
			_ *PublishIntentRecord, _ int) error {

			return nil
		})
	}, func() {})
}

// VisitPublishIntentRecordsInTx validates and visits every durable signed
// intent in the caller's read transaction. The decoded records are detached
// from DB buffers. encodedSize is the on-disk value length for bounded cold
// snapshots. A version-one record has unknown nursery provenance.
func VisitPublishIntentRecordsInTx(tx kvdb.RTx,
	visit func(chainhash.Hash, *PublishIntentRecord, int) error) error {

	if visit == nil {
		return ErrPublishIntentConflict
	}
	bucket := tx.ReadBucket(publishIntentBucketKey)
	if bucket == nil {
		return errNoPublishIntentBucket
	}
	return bucket.ForEach(func(key, value []byte) error {
		if len(key) != chainhash.HashSize || value == nil {
			return ErrPublishIntentConflict
		}
		var txid chainhash.Hash
		copy(txid[:], key)
		record, err := decodePublishIntentRecord(txid, value)
		if err != nil {
			return fmt.Errorf("publish intent %v: %w", txid, err)
		}
		return visit(txid, record, len(value))
	})
}

func decodePublishIntentRecord(txid chainhash.Hash,
	encoded []byte) (*PublishIntentRecord, error) {

	if !validPublishIntentEnvelope(encoded) {
		return nil, ErrPublishIntentConflict
	}
	version := encoded[0]
	payload := encoded[1+sha256.Size:]
	expected := sha256.Sum256(payload)
	if !bytes.Equal(expected[:], encoded[1:1+sha256.Size]) {
		return nil, ErrPublishIntentConflict
	}
	var admissions []NurseryAdmission
	if version == linkedIntentVersion {
		const admissionSize = 36 + 2*chainhash.HashSize
		if len(payload) < 4+admissionSize+1 {
			return nil, ErrPublishIntentConflict
		}
		count := byteOrder.Uint32(payload[:4])
		if count == 0 || count > uint32((len(payload)-5)/admissionSize) {
			return nil, ErrPublishIntentConflict
		}
		admissions = make([]NurseryAdmission, int(count))
		var previous [36]byte
		for i := range admissions {
			start := 4 + i*admissionSize
			key := payload[start : start+36]
			if i > 0 && bytes.Compare(previous[:], key) >= 0 {
				return nil, ErrPublishIntentConflict
			}
			copy(previous[:], key)
			copy(admissions[i].OutPoint.Hash[:], key[:32])
			admissions[i].OutPoint.Index = byteOrder.Uint32(
				key[32:],
			)
			copy(admissions[i].Generation[:],
				payload[start+36:start+68])
			copy(admissions[i].Token[:],
				payload[start+68:start+admissionSize])
			if admissions[i].Generation == (chainhash.Hash{}) ||
				admissions[i].Token == (chainhash.Hash{}) {

				return nil, ErrPublishIntentConflict
			}
		}
		payload = payload[4+int(count)*admissionSize:]
	}
	if len(payload) == 0 || len(payload) > wire.MaxBlockPayload {
		return nil, ErrPublishIntentConflict
	}
	reader := bytes.NewReader(payload)
	var txn wire.MsgTx
	if err := txn.Deserialize(reader); err != nil {
		return nil, err
	}
	if reader.Len() != 0 || txn.TxHash() != txid {
		return nil, ErrPublishIntentConflict
	}
	var roundtrip bytes.Buffer
	if err := txn.Serialize(&roundtrip); err != nil {
		return nil, err
	}
	if !bytes.Equal(roundtrip.Bytes(), payload) {
		return nil, ErrPublishIntentConflict
	}
	if len(admissions) > len(txn.TxIn) {
		return nil, ErrPublishIntentConflict
	}
	inputs := make(map[wire.OutPoint]int, len(txn.TxIn))
	for _, in := range txn.TxIn {
		inputs[in.PreviousOutPoint]++
	}
	for _, admission := range admissions {
		if inputs[admission.OutPoint] != 1 {
			return nil, ErrPublishIntentConflict
		}
	}
	return &PublishIntentRecord{
		Tx:                &txn,
		NurseryAdmissions: admissions,
	}, nil
}

// migrateTxHashes migrates nursery finalized txes to the tx hashes bucket.
// This remains store-local for compatibility with old sweep status records;
// the channel DB separately gates journal downgrades.
//
// TODO(yy): delete this function once nursery is removed.
func migrateTxHashes(tx kvdb.RwTx, txHashesBucket kvdb.RwBucket,
	chainHash *chainhash.Hash) error {

	log.Infof("Migrating UTXO nursery finalized TXIDs")

	// Compose chain bucket key.
	var b bytes.Buffer
	if _, err := b.Write(utxnChainPrefix); err != nil {
		return err
	}

	if _, err := b.Write(chainHash[:]); err != nil {
		return err
	}

	// Get chain bucket if exists.
	chainBucket := tx.ReadWriteBucket(b.Bytes())
	if chainBucket == nil {
		return nil
	}

	// Retrieve the existing height index.
	hghtIndex := chainBucket.NestedReadWriteBucket(utxnHeightIndexKey)
	if hghtIndex == nil {
		return nil
	}

	// Retrieve all heights.
	err := hghtIndex.ForEach(func(k, v []byte) error {
		heightBucket := hghtIndex.NestedReadWriteBucket(k)
		if heightBucket == nil {
			return nil
		}

		// Get finalized tx for height.
		txBytes := heightBucket.Get(utxnFinalizedKndrTxnKey)
		if txBytes == nil {
			return nil
		}

		// Deserialize and skip tx if it cannot be deserialized.
		tx := &wire.MsgTx{}
		err := tx.Deserialize(bytes.NewReader(txBytes))
		if err != nil {
			log.Warnf("Cannot deserialize utxn tx")
			return nil
		}

		// Calculate hash.
		hash := tx.TxHash()

		// Insert utxn tx hash in hashes bucket.
		log.Debugf("Inserting nursery tx %v in hash list "+
			"(height=%v)", hash, byteOrder.Uint32(k))

		// Create the transaction record. Since this is an old record,
		// we can assume it's already been published. Although it's
		// possible to calculate the fees and fee rate used here, we
		// skip it as it's unlikely we'd perform RBF on these old
		// sweeping transactions.
		tr := &TxRecord{
			Txid:      hash,
			Published: true,
		}

		// Serialize tx record.
		var b bytes.Buffer
		err = serializeTxRecord(&b, tr)
		if err != nil {
			return err
		}

		return txHashesBucket.Put(tr.Txid[:], b.Bytes())
	})
	if err != nil {
		return err
	}

	return nil
}

// StoreTx stores that we are about to publish a tx.
func (s *sweeperStore) StoreTx(tr *TxRecord) error {
	return kvdb.Update(s.db, func(tx kvdb.RwTx) error {
		txHashesBucket := tx.ReadWriteBucket(txHashesBucketKey)
		if txHashesBucket == nil {
			return errNoTxHashesBucket
		}

		// Serialize tx record.
		var b bytes.Buffer
		err := serializeTxRecord(&b, tr)
		if err != nil {
			return err
		}

		return txHashesBucket.Put(tr.Txid[:], b.Bytes())
	}, func() {})
}

// IsOurTx determines whether a tx is published by us, based on its hash.
func (s *sweeperStore) IsOurTx(hash chainhash.Hash) bool {
	var ours bool

	err := kvdb.View(s.db, func(tx kvdb.RTx) error {
		txHashesBucket := tx.ReadBucket(txHashesBucketKey)
		// If the root bucket cannot be found, we consider the tx to be
		// not found in our db.
		if txHashesBucket == nil {
			log.Error("Tx hashes bucket not found in sweeper store")
			return nil
		}

		ours = txHashesBucket.Get(hash[:]) != nil

		return nil
	}, func() {
		ours = false
	})
	if err != nil {
		return false
	}

	return ours
}

// ListSweeps lists all the sweep transactions we have in the sweeper store.
func (s *sweeperStore) ListSweeps() ([]chainhash.Hash, error) {
	var sweepTxns []chainhash.Hash

	if err := kvdb.View(s.db, func(tx kvdb.RTx) error {
		txHashesBucket := tx.ReadBucket(txHashesBucketKey)
		if txHashesBucket == nil {
			return errNoTxHashesBucket
		}

		return txHashesBucket.ForEach(func(resKey, _ []byte) error {
			txid, err := chainhash.NewHash(resKey)
			if err != nil {
				return err
			}

			sweepTxns = append(sweepTxns, *txid)

			return nil
		})
	}, func() {
		sweepTxns = nil
	}); err != nil {
		return nil, err
	}

	return sweepTxns, nil
}

// GetTx queries the database to find the tx that matches the given txid.
// Returns ErrTxNotFound if it cannot be found.
func (s *sweeperStore) GetTx(txid chainhash.Hash) (*TxRecord, error) {
	// Create a record.
	tr := &TxRecord{}

	var err error
	err = kvdb.View(s.db, func(tx kvdb.RTx) error {
		txHashesBucket := tx.ReadBucket(txHashesBucketKey)
		if txHashesBucket == nil {
			return errNoTxHashesBucket
		}

		txBytes := txHashesBucket.Get(txid[:])
		if txBytes == nil {
			return ErrTxNotFound
		}

		// For old records, we'd get an empty byte slice here. We can
		// assume it's already been published. Although it's possible
		// to calculate the fees and fee rate used here, we skip it as
		// it's unlikely we'd perform RBF on these old sweeping
		// transactions.
		//
		// TODO(yy): remove this check once migration is added.
		if len(txBytes) == 0 {
			tr.Published = true
			return nil
		}

		tr, err = deserializeTxRecord(bytes.NewReader(txBytes))
		if err != nil {
			return err
		}

		return nil
	}, func() {
		tr = &TxRecord{}
	})
	if err != nil {
		return nil, err
	}

	// Attach the txid to the record.
	tr.Txid = txid

	return tr, nil
}

// DeleteTx removes the given tx from db.
func (s *sweeperStore) DeleteTx(txid chainhash.Hash) error {
	return kvdb.Update(s.db, func(tx kvdb.RwTx) error {
		txHashesBucket := tx.ReadWriteBucket(txHashesBucketKey)
		if txHashesBucket == nil {
			return errNoTxHashesBucket
		}

		return txHashesBucket.Delete(txid[:])
	}, func() {})
}

// Compile-time constraint to ensure sweeperStore implements SweeperStore.
var _ SweeperStore = (*sweeperStore)(nil)
