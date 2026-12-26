package contractcourt

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/wire"
	"github.com/lightningnetwork/lnd/channeldb"
	graphdb "github.com/lightningnetwork/lnd/graph/db"
	"github.com/lightningnetwork/lnd/input"
	"github.com/lightningnetwork/lnd/kvdb"
	"github.com/lightningnetwork/lnd/lnwallet"
	"github.com/lightningnetwork/lnd/sweep"
)

//	              Overview of Nursery Store Storage Hierarchy
//
//   CHAIN SEGMENTATION
//
//   The root directory of a nursery store is bucketed by the chain hash and
//   the 'utxn' prefix. This allows multiple utxo nurseries for distinct chains
//   to simultaneously use the same channel.DB instance. This is critical for
//   providing replay protection and more to isolate chain-specific data in the
//   multichain setting.
//
//   utxn<chain-hash>/
//   |
//   |   CHANNEL INDEX
//   |
//   |   The channel index contains a directory for each channel that has a
//   |   non-zero number of outputs being tracked by the nursery store.
//   |   Inside each channel directory are files containing serialized spendable
//   |   outputs that are awaiting some state transition. The name of each file
//   |   contains the outpoint of the spendable output in the file, and is
//   |   prefixed with 4-byte state prefix, indicating whether the spendable
//   |   output is a crib, preschool, or kindergarten, or graduated output. The
//   |   nursery store supports the ability to enumerate all outputs for a
//   |   particular channel, which is useful in constructing nursery reports.
//   |
//   ├── channel-index-key/
//   │   ├── <chan-point-1>/                      <- CHANNEL BUCKET
//   |   |   ├── <state-prefix><outpoint-1>: <spendable-output-1>
//   |   |   └── <state-prefix><outpoint-2>: <spendable-output-2>
//   │   ├── <chan-point-2>/
//   |   |   └── <state-prefix><outpoint-3>: <spendable-output-3>
//   │   └── <chan-point-3>/
//   |       ├── <state-prefix><outpoint-4>: <spendable-output-4>
//   |       └── <state-prefix><outpoint-5>: <spendable-output-5>
//   |
//   |   HEIGHT INDEX
//   |
//   |   The height index contains a directory for each height at which the
//   |   nursery still has scheduled actions. If an output is a crib or
//   |   kindergarten output, it will have an associated entry in the height
//   |   index. Inside a particular height directory, the structure is similar
//   |   to that of the channel index, containing multiple channel directories,
//   |   each of which contains subdirectories named with a prefixed outpoint
//   |   belonging to the channel. Enumerating these combinations yields a
//   |   relative file path:
//   |     e.g. <chan-point-3>/<prefix><outpoint-2>/
//   |   that can be queried in the channel index to retrieve the serialized
//   |   output.
//   |
//   └── height-index-key/
//       ├── <height-1>/                             <- HEIGHT BUCKET
//       |   ├── <chan-point-3>/                     <- HEIGHT-CHANNEL BUCKET
//       |   |    ├── <state-prefix><outpoint-4>: "" <- PREFIXED OUTPOINT
//       |   |    └── <state-prefix><outpoint-5>: ""
//       |   ├── <chan-point-2>/
//       |   |    └── <state-prefix><outpoint-3>: ""
//       └── <height-2>/
//           └── <chan-point-1>/
//                └── <state-prefix><outpoint-1>: ""
//                └── <state-prefix><outpoint-2>: ""

// TODO(joostjager): Add database migration to clean up now unused last
// graduated height and finalized txes. This also prevents people downgrading
// and surprising the downgraded nursery with missing data.

// NurseryStorer abstracts the persistent storage layer for the utxo nursery.
// Concretely, it stores commitment and htlc outputs until any time-bounded
// constraints have fully matured. The store exposes methods for enumerating its
// contents, and persisting state transitions detected by the utxo nursery.
type NurseryStorer interface {
	// CreateSweepOffer returns a handoff identity only for a marker created
	// and committed by this call. A persisted replay cannot receive it.
	CreateSweepOffer(*kidOutput, chainhash.Hash) (*NurserySweepOffer, error)

	// AcknowledgeSweeperAdmission permits linked intent only after Sweeper's
	// collector has accepted the exact fresh offer in this store instance.
	AcknowledgeSweeperAdmission(sweep.NurseryAdmission) error

	// RevokeSweepOfferAdmission removes in-memory publication authority.
	// It does not delete the durable marker or retract network exposure.
	RevokeSweepOfferAdmission(sweep.NurseryAdmission) error

	// Incubate registers a set of CSV delayed outputs (incoming HTLC's on
	// our commitment transaction, or a commitment output), and a slice of
	// outgoing htlc outputs to be swept back into the user's wallet. The
	// event is persisted to disk, such that the nursery can resume the
	// incubation process after a potential crash.
	Incubate([]kidOutput, []babyOutput) error

	// CribToKinder atomically moves a babyOutput in the crib bucket to the
	// kindergarten bucket. Baby outputs are outgoing HTLC's which require
	// us to go to the second-layer to claim. The now mature kidOutput
	// contained in the babyOutput will be stored as it waits out the
	// kidOutput's CSV delay.
	CribToKinder(*babyOutput) error

	// PreschoolToKinder atomically moves a kidOutput from the preschool
	// bucket to the kindergarten bucket. This transition should be executed
	// after receiving confirmation of the preschool output. Incoming HTLC's
	// we need to go to the second-layer to claim, and also our commitment
	// outputs fall into this class.
	//
	// An additional parameter specifies the last graduated height. This is
	// used in case of late registration. It schedules the output for sweep
	// at the next epoch even though it has already expired earlier.
	PreschoolToKinder(kid *kidOutput, lastGradHeight uint32) error

	// RevertKinderToPreschool atomically removes the scheduled height for a
	// preschool-derived output whose confirmation was disconnected. The
	// output is persisted as unconfirmed without losing its sweep details.
	RevertKinderToPreschool(*wire.OutPoint, *wire.OutPoint) error

	// GraduateKinder atomically moves an output at the provided height into
	// the graduated status. This involves removing the kindergarten entries
	// from both the height and channel indexes. The height bucket will be
	// opportunistically pruned from the height index as outputs are
	// removed.
	GraduateKinder(height uint32, output *kidOutput) error

	// FetchPreschools returns a list of all outputs currently stored in
	// the preschool bucket.
	FetchPreschools() ([]kidOutput, error)

	// FetchClass returns a list of kindergarten and crib outputs whose
	// timelocks expire at the given height.
	FetchClass(height uint32) ([]kidOutput, []babyOutput, error)

	// HeightsBelowOrEqual returns the lowest non-empty heights in the
	// height index, that exist at or below the provided upper bound.
	HeightsBelowOrEqual(height uint32) ([]uint32, error)

	// ForChanOutputs iterates over all outputs being incubated for a
	// particular channel point. This method accepts a callback that allows
	// the caller to process each key-value pair. The key will be a prefixed
	// outpoint, and the value will be the serialized bytes for an output,
	// whose type should be inferred from the key's prefix.
	ForChanOutputs(*wire.OutPoint, func([]byte, []byte) error, func()) error

	// ListChannels returns all channels the nursery is currently tracking.
	ListChannels() ([]wire.OutPoint, error)

	// IsMatureChannel determines the whether or not all of the outputs in a
	// particular channel bucket have been marked as graduated.
	IsMatureChannel(*wire.OutPoint) (bool, error)

	// RemoveChannel channel erases all entries from the channel bucket for
	// the provided channel point, this method should only be called if
	// IsMatureChannel indicates the channel is ready for removal.
	RemoveChannel(*wire.OutPoint) error
}

var (
	// utxnChainPrefix is used to prefix a particular chain hash and create
	// the root-level, chain-segmented bucket for each nursery store.
	utxnChainPrefix = []byte("utxn")

	// channelIndexKey is a static key used to lookup the bucket containing
	// all of the nursery's active channels.
	channelIndexKey = []byte("channel-index")

	// channelIndexKey is a static key used to retrieve a directory
	// containing all heights for which the nursery will need to take
	// action.
	heightIndexKey = []byte("height-index")

	// sweepOfferIndexKey holds immutable exposure-uncertainty records keyed
	// by output outpoint, separately from the nursery state prefixes.
	sweepOfferIndexKey = []byte("sweep-offer-index")
)

const (
	sweepOfferVersion     = byte(2)
	legacySweepOfferSize  = 1 + 36 + 4 + chainhash.HashSize + 4 + sha256.Size
	sweepOfferPayloadSize = legacySweepOfferSize + 2*chainhash.HashSize
	currentSweepOfferSize = sweepOfferPayloadSize + sha256.Size
)

// NurserySweepOffer records that a kindergarten output may have been offered
// to Sweeper. Its presence is exposure uncertainty across process restarts.
// No field in this record licenses a reorg demotion or a new offer.
type NurserySweepOffer struct {
	OutPoint    wire.OutPoint
	ChanPoint   wire.OutPoint
	ConfHeight  uint32
	ConfBlock   chainhash.Hash
	ClassHeight uint32
	KidDigest   [sha256.Size]byte
	// Generation is an opaque unique identity for this offered epoch.
	Generation chainhash.Hash
	// AdmissionToken identifies its first in-memory Sweeper handoff. A
	// persisted token never authorizes an automatic handoff after restart.
	AdmissionToken chainhash.Hash
}

// Defines the state prefixes that will be used to persistently track an
// output's progress through the nursery.
// NOTE: Each state prefix MUST be exactly 4 bytes in length, the nursery logic
// depends on the ability to create keys for a different state by overwriting
// an existing state prefix.
var (
	// cribPrefix is the state prefix given to htlc outputs waiting for
	// their first-stage, absolute locktime to elapse.
	cribPrefix = []byte("crib")

	// psclPrefix is the state prefix given to commitment outputs awaiting
	// the confirmation of the commitment transaction, as this solidifies
	// the absolute height at which they can be spent.
	psclPrefix = []byte("pscl")

	// kndrPrefix is the state prefix given to all CSV delayed outputs,
	// either from the commitment transaction, or a stage-one htlc
	// transaction, whose maturity height has solidified. Outputs marked in
	// this state are in their final stage of incubation within the nursery,
	// and will be swept into the wallet after waiting out the relative
	// timelock.
	kndrPrefix = []byte("kndr")

	// gradPrefix is the state prefix given to all outputs that have been
	// completely incubated. Once all outputs have been marked as graduated,
	// this serves as a persistent marker that the nursery should mark the
	// channel fully closed in the channeldb.
	gradPrefix = []byte("grad")
)

// prefixChainKey creates the root level keys for the nursery store. The keys
// are comprised of a nursery-specific prefix and the intended chain hash that
// this nursery store will be used for. This allows multiple nursery stores to
// isolate their state when operating on multiple chains or forks.
func prefixChainKey(sysPrefix []byte, hash *chainhash.Hash) ([]byte, error) {
	// Create a buffer to which we will write the system prefix, e.g.
	// "utxn", followed by the provided chain hash.
	var pfxChainBuffer bytes.Buffer
	if _, err := pfxChainBuffer.Write(sysPrefix); err != nil {
		return nil, err
	}

	if _, err := pfxChainBuffer.Write(hash[:]); err != nil {
		return nil, err
	}

	return pfxChainBuffer.Bytes(), nil
}

// prefixOutputKey creates a serialized key that prefixes the serialized
// outpoint with the provided state prefix. The returned bytes will be of the
// form <prefix><outpoint>.
func prefixOutputKey(statePrefix []byte,
	outpoint wire.OutPoint) ([]byte, error) {

	// Create a buffer to which we will first write the state prefix,
	// followed by the outpoint.
	var pfxOutputBuffer bytes.Buffer
	if _, err := pfxOutputBuffer.Write(statePrefix); err != nil {
		return nil, err
	}

	err := graphdb.WriteOutpoint(&pfxOutputBuffer, &outpoint)
	if err != nil {
		return nil, err
	}

	return pfxOutputBuffer.Bytes(), nil
}

// NurseryStore is a concrete instantiation of a NurseryStore that is backed by
// a channeldb.DB instance.
type NurseryStore struct {
	chainHash chainhash.Hash
	db        *channeldb.DB

	pfxChainKey []byte
	// currentOffers contains only markers committed through this store
	// instance. A reopened store must not authorize a token read from disk.
	offerMu sync.RWMutex
	// outboundMu serializes marker creation with an unmarked Core send.
	// Marker writers acquire offerMu before outboundMu; sends acquire only
	// outboundMu and retain it until the Core call returns.
	outboundMu     sync.RWMutex
	currentOffers  map[wire.OutPoint]sweepOfferAuthority
	canonicalMu    sync.RWMutex
	canonicalCheck func([]canonicalNurseryOffer) error
	// outboundAuth exists only during a synchronous, journaled tagged
	// publication callback. authMu is never held while taking offerMu,
	// outboundMu, or a channel DB transaction.
	authMu       sync.Mutex
	outboundAuth map[string]*nurseryOutboundAuthority
	// taggedSendMu orders an observed nursery disconnect with the complete
	// journal/callback attempt. Suspension is monotonic until a new store is
	// constructed after cold reconciliation.
	taggedSendMu    sync.RWMutex
	taggedSuspended atomic.Bool
}

type nurseryOutboundAuthority struct {
	markers map[string]struct{}
	offers  []canonicalNurseryOffer
	sends   int
	closing bool
	drained chan struct{}
}

// SetCanonicalChainIO binds the chain reader for tagged publication exactly
// once. An unbound store refuses tagged sends.
func (ns *NurseryStore) SetCanonicalChainIO(chainIO lnwallet.BlockChainIO) error {
	if chainIO == nil {
		return ErrSweepOfferUnresolved
	}
	ns.canonicalMu.Lock()
	defer ns.canonicalMu.Unlock()
	if ns.canonicalCheck != nil {
		return ErrSweepOfferUnresolved
	}
	ns.canonicalCheck = func(offers []canonicalNurseryOffer) error {
		return validateCanonicalNurseryOffers(chainIO, ns.chainHash, offers)
	}
	return nil
}

func (ns *NurseryStore) checkCanonicalOffers(
	offers []canonicalNurseryOffer) error {

	ns.canonicalMu.RLock()
	check := ns.canonicalCheck
	ns.canonicalMu.RUnlock()
	if check == nil {
		return ErrSweepOfferUnresolved
	}
	return check(offers)
}

type sweepOfferAuthority struct {
	identity sweep.NurseryAdmission
	accepted bool
}

// NewNurseryStore accepts a chain hash and a channeldb.DB instance, returning
// an instance of NurseryStore who's database is properly segmented for the
// given chain.
func NewNurseryStore(chainHash *chainhash.Hash,
	db *channeldb.DB) (*NurseryStore, error) {

	// Prefix the provided chain hash with "utxn" to create the key for the
	// nursery store's root bucket, ensuring each one has proper chain
	// segmentation.
	pfxChainKey, err := prefixChainKey(utxnChainPrefix, chainHash)
	if err != nil {
		return nil, err
	}
	err = kvdb.View(db, func(tx kvdb.RTx) error {
		var meta channeldb.Meta
		if err := channeldb.FetchMeta(&meta, tx); err != nil {
			return err
		}
		if meta.DbVersionNumber < channeldb.NurseryJournalRootVersion {
			return fmt.Errorf("nursery journal requires DB version %d",
				channeldb.NurseryJournalRootVersion)
		}
		mode, err := channeldb.FetchNurseryProvenance(tx)
		if err != nil {
			return err
		}
		if mode != channeldb.NurseryProvenanceLegacy {
			return fmt.Errorf("unsupported nursery provenance " +
				"mode for journal epoch")
		}
		if tx.ReadBucket([]byte(channeldb.SweepPublishIntentBucketName)) ==
			nil {

			return fmt.Errorf("nursery journal bucket absent")
		}
		return nil
	}, func() {})
	if err != nil {
		return nil, err
	}

	return &NurseryStore{
		chainHash:     *chainHash,
		db:            db,
		pfxChainKey:   pfxChainKey,
		currentOffers: make(map[wire.OutPoint]sweepOfferAuthority),
		outboundAuth:  make(map[string]*nurseryOutboundAuthority),
	}, nil
}

// ErrSweepOfferExists prevents an existing uncertainty marker from being
// overwritten by a later offer for the same outpoint.
var ErrSweepOfferExists = errors.New("nursery sweep offer already recorded")

// ErrSweepOfferReplay means the persisted marker exactly matches the current
// kindergarten record and proposed block/class identity. It does not prove
// that a prior network submission was withdrawn or authorize another handoff.
var ErrSweepOfferReplay = errors.New("nursery sweep offer exact replay")

// ErrSweepOfferUnresolved prevents a nursery transition from treating a
// possibly offered output as if it had never reached Sweeper. The marker must
// remain intact until a separate, proven withdrawal or spend resolution.
var ErrSweepOfferUnresolved = errors.New("nursery sweep offer unresolved")

func sweepOfferOutpointKey(outpoint wire.OutPoint) ([]byte, error) {
	var buf bytes.Buffer
	if err := graphdb.WriteOutpoint(&buf, &outpoint); err != nil {
		return nil, err
	}
	if buf.Len() != 36 {
		return nil, fmt.Errorf("invalid sweep offer outpoint length")
	}
	return buf.Bytes(), nil
}

func stateOutpoint(pfxKey []byte) (wire.OutPoint, error) {
	var outpoint wire.OutPoint
	if len(pfxKey) != 4+36 {
		return outpoint, fmt.Errorf("invalid nursery state key length")
	}
	err := graphdb.ReadOutpoint(
		bytes.NewReader(pfxKey[4:]), &outpoint,
	)
	return outpoint, err
}

// rejectUnresolvedSweepOffer must run inside the same write transaction as a
// state transition. A marker's presence alone is enough to reject a blind
// rebind; even an unknown marker version cannot make the output safe.
func (ns *NurseryStore) rejectUnresolvedSweepOffer(tx kvdb.RwTx,
	outpoint wire.OutPoint) error {

	chainBucket := tx.ReadWriteBucket(ns.pfxChainKey)
	marked, err := hasUnresolvedSweepOffer(chainBucket, outpoint)
	if err != nil {
		return err
	}
	if marked {
		return ErrSweepOfferUnresolved
	}
	return nil
}

func hasUnresolvedSweepOffer(chainBucket kvdb.RBucket,
	outpoint wire.OutPoint) (bool, error) {

	if chainBucket == nil {
		return false, nil
	}
	markerBucket := chainBucket.NestedReadBucket(sweepOfferIndexKey)
	if markerBucket == nil {
		return false, nil
	}
	markerKey, err := sweepOfferOutpointKey(outpoint)
	if err != nil {
		return false, err
	}
	return markerBucket.Get(markerKey) != nil, nil
}

// hasUnresolvedSweepOfferForChannel also finds orphan markers whose channel
// row is missing. A malformed marker makes channel cleanup uncertain.
func hasUnresolvedSweepOfferForChannel(chainBucket kvdb.RBucket,
	chanPoint *wire.OutPoint) (bool, error) {

	if chainBucket == nil {
		return false, nil
	}
	markerBucket := chainBucket.NestedReadBucket(sweepOfferIndexKey)
	if markerBucket == nil {
		return false, nil
	}
	marked := false
	err := markerBucket.ForEach(func(key, value []byte) error {
		if len(key) != 36 || value == nil {
			return fmt.Errorf("invalid nursery sweep offer index entry")
		}
		var outpoint wire.OutPoint
		if err := graphdb.ReadOutpoint(
			bytes.NewReader(key), &outpoint,
		); err != nil {
			return err
		}
		offer, err := decodeSweepOffer(outpoint, value)
		if err != nil {
			return err
		}
		if offer.ChanPoint == *chanPoint {
			marked = true
		}
		return nil
	})
	return marked, err
}

func encodeSweepOffer(offer *NurserySweepOffer) ([]byte, error) {
	if offer == nil || offer.ConfHeight == 0 ||
		offer.ConfBlock == (chainhash.Hash{}) ||
		offer.Generation == (chainhash.Hash{}) ||
		offer.AdmissionToken == (chainhash.Hash{}) {

		return nil, fmt.Errorf("invalid nursery sweep offer identity")
	}
	outpointBytes, err := sweepOfferOutpointKey(offer.OutPoint)
	if err != nil {
		return nil, err
	}
	chanBytes, err := sweepOfferOutpointKey(offer.ChanPoint)
	if err != nil {
		return nil, err
	}
	value := make([]byte, currentSweepOfferSize)
	value[0] = sweepOfferVersion
	copy(value[1:37], chanBytes)
	byteOrder.PutUint32(value[37:41], offer.ConfHeight)
	copy(value[41:73], offer.ConfBlock[:])
	byteOrder.PutUint32(value[73:77], offer.ClassHeight)
	copy(value[77:legacySweepOfferSize], offer.KidDigest[:])
	copy(value[legacySweepOfferSize:legacySweepOfferSize+chainhash.HashSize],
		offer.Generation[:])
	copy(value[legacySweepOfferSize+chainhash.HashSize:sweepOfferPayloadSize],
		offer.AdmissionToken[:])
	checksum := sha256.Sum256(append(outpointBytes,
		value[:sweepOfferPayloadSize]...))
	copy(value[sweepOfferPayloadSize:], checksum[:])
	return value, nil
}

func decodeSweepOffer(outpoint wire.OutPoint,
	value []byte) (*NurserySweepOffer, error) {

	legacy := len(value) == legacySweepOfferSize && value[0] == 1
	current := len(value) == currentSweepOfferSize &&
		value[0] == sweepOfferVersion
	if !legacy && !current {
		return nil, fmt.Errorf("invalid sweep offer version or length for %v",
			outpoint)
	}
	if current {
		outpointBytes, err := sweepOfferOutpointKey(outpoint)
		if err != nil {
			return nil, err
		}
		checksum := sha256.Sum256(append(outpointBytes,
			value[:sweepOfferPayloadSize]...))
		if !bytes.Equal(checksum[:], value[sweepOfferPayloadSize:]) {
			return nil, fmt.Errorf("invalid sweep offer checksum for %v",
				outpoint)
		}
	}
	var chanPoint wire.OutPoint
	if err := graphdb.ReadOutpoint(
		bytes.NewReader(value[1:37]), &chanPoint,
	); err != nil {
		return nil, err
	}
	offer := &NurserySweepOffer{
		OutPoint:    outpoint,
		ChanPoint:   chanPoint,
		ConfHeight:  byteOrder.Uint32(value[37:41]),
		ClassHeight: byteOrder.Uint32(value[73:77]),
	}
	copy(offer.ConfBlock[:], value[41:73])
	copy(offer.KidDigest[:], value[77:legacySweepOfferSize])
	if current {
		copy(offer.Generation[:], value[legacySweepOfferSize:legacySweepOfferSize+chainhash.HashSize])
		copy(offer.AdmissionToken[:], value[legacySweepOfferSize+chainhash.HashSize:sweepOfferPayloadSize])
		if offer.Generation == (chainhash.Hash{}) ||
			offer.AdmissionToken == (chainhash.Hash{}) {

			return nil, fmt.Errorf("invalid sweep offer identity for %v",
				outpoint)
		}
	}
	if offer.ConfHeight == 0 || offer.ConfBlock == (chainhash.Hash{}) {
		return nil, fmt.Errorf("invalid sweep offer confirmation for %v",
			outpoint)
	}
	return offer, nil
}

// RecordSweepOffer retains the marker-only interface for callers that do not
// hand an input to Sweeper. It does not register current-store authority.
func (ns *NurseryStore) RecordSweepOffer(kid *kidOutput,
	confBlock chainhash.Hash) error {
	ns.offerMu.Lock()
	defer ns.offerMu.Unlock()
	ns.outboundMu.Lock()
	defer ns.outboundMu.Unlock()

	var ignored *NurserySweepOffer
	return ns.recordSweepOffer(kid, confBlock, &ignored)
}

// CreateSweepOffer inserts one immutable may-have-been-offered marker and
// returns its identity only after this call commits it. Existing markers,
// including exact replays, never return a token for another handoff. The
// write checks exact kindergarten bytes and both indexes in one transaction.
func (ns *NurseryStore) CreateSweepOffer(kid *kidOutput,
	confBlock chainhash.Hash) (*NurserySweepOffer, error) {

	// Serialize marker creation and local authority registration with
	// retirement, including both nursery state transitions below.
	ns.offerMu.Lock()
	defer ns.offerMu.Unlock()
	ns.outboundMu.Lock()
	defer ns.outboundMu.Unlock()
	var created *NurserySweepOffer
	err := ns.recordSweepOffer(kid, confBlock, &created)
	if err != nil {
		return nil, err
	}
	if created == nil {
		return nil, ErrSweepOfferUnresolved
	}
	admission := sweep.NurseryAdmission{
		OutPoint: created.OutPoint, Generation: created.Generation,
		Token: created.AdmissionToken,
	}
	ns.currentOffers[created.OutPoint] = sweepOfferAuthority{
		identity: admission,
	}
	return created, nil
}

// AcknowledgeSweeperAdmission marks the first exact collector handoff of a
// newly created offer. Only the configured Sweeper collector should call it;
// it does not establish chain canonicality or prove absence of prior sends.
func (ns *NurseryStore) AcknowledgeSweeperAdmission(
	admission sweep.NurseryAdmission) error {

	ns.offerMu.Lock()
	defer ns.offerMu.Unlock()
	authority, found := ns.currentOffers[admission.OutPoint]
	if !found || authority.identity != admission || authority.accepted {
		return ErrSweepOfferUnresolved
	}
	authority.accepted = true
	ns.currentOffers[admission.OutPoint] = authority
	return nil
}

// RevokeSweepOfferAdmission removes only the exact current-store authority.
// The durable marker and journal remain for reconciliation after any send.
func (ns *NurseryStore) RevokeSweepOfferAdmission(
	admission sweep.NurseryAdmission) error {

	ns.offerMu.Lock()
	defer ns.offerMu.Unlock()
	authority, found := ns.currentOffers[admission.OutPoint]
	if !found || authority.identity != admission {
		return ErrSweepOfferUnresolved
	}
	delete(ns.currentOffers, admission.OutPoint)
	return nil
}

// retireCurrentOfferLocked stops this store instance from writing another
// linked intent after a nursery reorg or terminal result. The caller holds
// offerMu through its DB transition so first creation cannot race retirement.
// Retirement persists even if that transition fails, while the durable marker
// remains for reconciliation.
func (ns *NurseryStore) retireCurrentOfferLocked(outpoint wire.OutPoint) {
	delete(ns.currentOffers, outpoint)
}

func (ns *NurseryStore) recordSweepOffer(kid *kidOutput,
	confBlock chainhash.Hash, created **NurserySweepOffer) error {

	if kid == nil || kid.OriginChanPoint() == nil ||
		kid.ConfHeight() == 0 || confBlock == (chainhash.Hash{}) {

		return fmt.Errorf("invalid nursery sweep offer")
	}
	var generation, token chainhash.Hash
	if _, err := rand.Read(generation[:]); err != nil {
		return fmt.Errorf("create nursery offer generation: %w", err)
	}
	if _, err := rand.Read(token[:]); err != nil {
		return fmt.Errorf("create nursery admission token: %w", err)
	}
	if generation == (chainhash.Hash{}) || token == (chainhash.Hash{}) {
		return fmt.Errorf("invalid nursery offer randomness")
	}
	switch kid.WitnessType() {
	case input.HtlcOfferedTimeoutSecondLevel,
		input.TaprootHtlcOfferedTimeoutSecondLevel,
		input.TaprootHtlcOfferedTimeoutSecondLevelFinal:

		return fmt.Errorf("crib-derived output %v needs separate offer state",
			kid.OutPoint())
	}
	outpoint := kid.OutPoint()
	chanPoint := kid.OriginChanPoint()
	markerKey, err := sweepOfferOutpointKey(outpoint)
	if err != nil {
		return err
	}
	chanKey, err := sweepOfferOutpointKey(*chanPoint)
	if err != nil {
		return err
	}
	kinderKey, err := prefixOutputKey(kndrPrefix, outpoint)
	if err != nil {
		return err
	}
	stateKeys := make([][]byte, 0, 4)
	for _, prefix := range [][]byte{cribPrefix, psclPrefix, kndrPrefix,
		gradPrefix} {

		key, err := prefixOutputKey(prefix, outpoint)
		if err != nil {
			return err
		}
		stateKeys = append(stateKeys, key)
	}
	var encoded bytes.Buffer
	if err := kid.Encode(&encoded); err != nil {
		return err
	}
	digest := sha256.Sum256(encoded.Bytes())

	return kvdb.Update(ns.db, func(tx kvdb.RwTx) error {
		chainBucket := tx.ReadWriteBucket(ns.pfxChainKey)
		if chainBucket == nil {
			return ErrContractNotFound
		}
		markerBucket := chainBucket.NestedReadWriteBucket(
			sweepOfferIndexKey,
		)
		var existingMarker []byte
		if markerBucket != nil {
			existingMarker = markerBucket.Get(markerKey)
		}
		chanBucket := ns.getChannelBucketWrite(tx, chanPoint)
		if chanBucket == nil ||
			!bytes.Equal(chanBucket.Get(kinderKey), encoded.Bytes()) {

			return fmt.Errorf("kindergarten offer %v changed", outpoint)
		}

		// Detect another state or channel for this outpoint before
		// recording a global outpoint marker.
		chanIndex := chainBucket.NestedReadWriteBucket(channelIndexKey)
		if chanIndex == nil {
			return fmt.Errorf("nursery channel index absent")
		}
		channelMatches := 0
		err := chanIndex.ForEach(func(chanBytes, value []byte) error {
			if value != nil {
				return nil
			}
			bucket := chanIndex.NestedReadWriteBucket(chanBytes)
			if bucket != nil {
				for _, key := range stateKeys {
					if bucket.Get(key) != nil {
						channelMatches++
					}
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		if channelMatches != 1 {
			return fmt.Errorf("output %v has %d channel entries",
				outpoint, channelMatches)
		}

		var classHeight uint32
		classMatches := 0
		kinderMatches := 0
		heightIndex := chainBucket.NestedReadWriteBucket(heightIndexKey)
		if heightIndex == nil {
			return fmt.Errorf("nursery height index absent")
		}
		err = heightIndex.ForEach(func(heightBytes, value []byte) error {
			if len(heightBytes) != 4 || value != nil {
				return nil
			}
			heightBucket := heightIndex.NestedReadWriteBucket(
				heightBytes,
			)
			if heightBucket == nil {
				return fmt.Errorf("nursery height bucket absent")
			}
			return heightBucket.ForEach(func(heightChanKey,
				value []byte) error {

				if value != nil {
					return nil
				}
				heightChan := heightBucket.NestedReadWriteBucket(
					heightChanKey,
				)
				if heightChan == nil {
					return fmt.Errorf("nursery height-channel bucket absent")
				}
				for _, key := range stateKeys {
					if heightChan.Get(key) == nil {
						continue
					}
					if !bytes.Equal(heightChanKey, chanKey) {
						return fmt.Errorf("output %v indexed under another channel",
							outpoint)
					}
					classHeight = byteOrder.Uint32(heightBytes)
					classMatches++
					if bytes.Equal(key, kinderKey) {
						kinderMatches++
					}
				}
				return nil
			})
		})
		if err != nil {
			return err
		}
		if classMatches != 1 || kinderMatches != 1 {
			return fmt.Errorf("output %v has %d maturity entries, %d kinder",
				outpoint, classMatches, kinderMatches)
		}

		offer := &NurserySweepOffer{
			OutPoint: outpoint, ChanPoint: *chanPoint,
			ConfHeight: kid.ConfHeight(), ConfBlock: confBlock,
			ClassHeight: classHeight, KidDigest: digest,
			Generation: generation, AdmissionToken: token,
		}
		if existingMarker != nil {
			existing, err := decodeSweepOffer(
				outpoint, existingMarker,
			)
			if err != nil {
				return err
			}
			if sameSweepOfferState(existing, offer) {
				return ErrSweepOfferReplay
			}
			return ErrSweepOfferExists
		}
		value, err := encodeSweepOffer(offer)
		if err != nil {
			return err
		}
		if markerBucket == nil {
			markerBucket, err = chainBucket.CreateBucketIfNotExists(
				sweepOfferIndexKey,
			)
			if err != nil {
				return err
			}
		}
		if err := markerBucket.Put(markerKey, value); err != nil {
			return err
		}
		*created = offer
		return nil
	}, func() { *created = nil })
}

// sameSweepOfferState classifies exact old-state replay without treating a
// persisted generation or token as permission for another handoff.
func sameSweepOfferState(a, b *NurserySweepOffer) bool {
	return a.OutPoint == b.OutPoint && a.ChanPoint == b.ChanPoint &&
		a.ConfHeight == b.ConfHeight && a.ConfBlock == b.ConfBlock &&
		a.ClassHeight == b.ClassHeight && a.KidDigest == b.KidDigest
}

// FetchSweepOffer returns an immutable marker, if present. A missing marker
// cannot establish that a pre-migration kindergarten output was never offered.
func (ns *NurseryStore) FetchSweepOffer(
	outpoint wire.OutPoint) (*NurserySweepOffer, error) {

	key, err := sweepOfferOutpointKey(outpoint)
	if err != nil {
		return nil, err
	}
	var offer *NurserySweepOffer
	err = kvdb.View(ns.db, func(tx kvdb.RTx) error {
		chainBucket := tx.ReadBucket(ns.pfxChainKey)
		if chainBucket == nil {
			return nil
		}
		markerBucket := chainBucket.NestedReadBucket(sweepOfferIndexKey)
		if markerBucket == nil {
			return chainBucket.ForEach(func(key, _ []byte) error {
				if bytes.Equal(key, sweepOfferIndexKey) {
					return fmt.Errorf("nursery sweep offer index is not a bucket")
				}
				return nil
			})
		}
		value := markerBucket.Get(key)
		if value == nil {
			return nil
		}
		offer, err = decodeSweepOffer(outpoint, value)
		return err
	}, func() { offer = nil })
	return offer, err
}

// RecordMarkerLinkedPublishIntent checks the persisted nursery identity for
// every marked input in a signed sweep transaction and records its linked
// journal entry in the same channel DB transaction. This checks database
// state only: the caller must separately hold a canonical-chain admission
// gate through publication, and cold wallet rebroadcast must be fenced before
// this can be used as a live handoff.
func (ns *NurseryStore) RecordMarkerLinkedPublishIntent(txn *wire.MsgTx,
	admissions []sweep.NurseryAdmission) error {
	return ns.recordMarkerLinkedPublishIntent(txn, admissions, nil)
}

// WithMarkerLinkedPublishIntent holds the current-store offer gate from linked
// journal commit through one synchronous publication attempt. The callback
// receives a copy of the exact journaled transaction and must not mutate it,
// reenter a NurseryStore writer, or wait for a Sweeper action that does so.
// A callback error still leaves the durable may-have-been-published record.
// A bound chain reader checks canonicality before and after the journal write;
// the exact Core permit checks again near each send. Cold wallet rebroadcast
// must still be reconciled before using this for live tagged publication.
func (ns *NurseryStore) WithMarkerLinkedPublishIntent(txn *wire.MsgTx,
	admissions []sweep.NurseryAdmission,
	attempt func(*wire.MsgTx) error) error {

	if attempt == nil {
		return ErrSweepOfferUnresolved
	}
	return ns.recordMarkerLinkedPublishIntent(txn, admissions, attempt)
}

// LatchTaggedOutbound stops new tagged sends immediately when a nursery
// disconnect or fault is observed. It never waits and is safe under u.mu.
func (ns *NurseryStore) LatchTaggedOutbound() {
	ns.taggedSuspended.Store(true)
}

// DrainTaggedOutbound waits for any upper tagged callback and its admitted
// Core sends to finish. Call it only after latching, and before taking u.mu;
// the callback can otherwise invert u.mu and the store offer lock.
func (ns *NurseryStore) DrainTaggedOutbound() {
	ns.taggedSendMu.Lock()
	ns.taggedSendMu.Unlock()
}

func (ns *NurseryStore) recordMarkerLinkedPublishIntent(txn *wire.MsgTx,
	admissions []sweep.NurseryAdmission,
	attempt func(*wire.MsgTx) error) error {

	if txn == nil || len(txn.TxIn) == 0 || len(admissions) == 0 {
		return ErrSweepOfferUnresolved
	}
	for _, in := range txn.TxIn {
		if in == nil {
			return ErrSweepOfferUnresolved
		}
	}
	for _, out := range txn.TxOut {
		if out == nil {
			return ErrSweepOfferUnresolved
		}
	}
	// Both validation and journal insertion use these snapshots, including
	// on a retry of the channel DB update closure.
	signedTx := txn.Copy()
	admissions = append([]sweep.NurseryAdmission(nil), admissions...)
	declared := make(map[wire.OutPoint]sweep.NurseryAdmission,
		len(admissions))
	for _, admission := range admissions {
		if _, duplicate := declared[admission.OutPoint]; duplicate ||
			admission.Generation == (chainhash.Hash{}) ||
			admission.Token == (chainhash.Hash{}) {

			return ErrSweepOfferUnresolved
		}
		declared[admission.OutPoint] = admission
	}
	// Retain the gates through the DB write and optional synchronous attempt.
	// The suspension gate must precede offerMu: the disconnect watcher drains
	// it before taking u.mu and retiring the current offer.
	if attempt != nil {
		ns.taggedSendMu.RLock()
		defer ns.taggedSendMu.RUnlock()
		if ns.taggedSuspended.Load() {
			return ErrSweepOfferUnresolved
		}
	}
	// Retain the offer gate through the DB write and optional attempt.
	// Do not call the public Record method from inside this read lock: a
	// waiting writer makes a recursive Go RWMutex read lock deadlock.
	ns.offerMu.RLock()
	defer ns.offerMu.RUnlock()
	for outpoint, admission := range declared {
		authority, found := ns.currentOffers[outpoint]
		if !found || authority.identity != admission ||
			!authority.accepted {

			return ErrSweepOfferUnresolved
		}
	}
	var canonical map[wire.OutPoint]canonicalNurseryOffer
	var canonicalBatch []canonicalNurseryOffer
	if attempt != nil {
		var err error
		canonical, err = ns.loadCanonicalOffers(declared)
		if err != nil {
			return err
		}
		canonicalBatch = canonicalOfferBatch(canonical)
		if err := ns.checkCanonicalOffers(canonicalBatch); err != nil {
			return err
		}
		if ns.taggedSuspended.Load() {
			return ErrSweepOfferUnresolved
		}
	}

	err := kvdb.Update(ns.db, func(dbtx kvdb.RwTx) error {
		chainBucket := dbtx.ReadWriteBucket(ns.pfxChainKey)
		if chainBucket == nil {
			return ErrSweepOfferUnresolved
		}
		markerBucket := chainBucket.NestedReadWriteBucket(
			sweepOfferIndexKey,
		)
		if markerBucket == nil {
			return ErrSweepOfferUnresolved
		}
		matched := 0
		relations := make(map[wire.OutPoint]*sweepInputRelation,
			len(signedTx.TxIn))
		missingMarkers := make(map[string]struct{})
		for _, in := range signedTx.TxIn {
			outpoint := in.PreviousOutPoint
			if _, duplicate := relations[outpoint]; duplicate {
				return ErrSweepOfferUnresolved
			}
			key, err := sweepOfferOutpointKey(outpoint)
			if err != nil {
				return err
			}
			encoded := markerBucket.Get(key)
			admission, tagged := declared[outpoint]
			if encoded == nil {
				if tagged {
					return ErrSweepOfferUnresolved
				}
				// Get also returns nil for a nested or malformed empty
				// marker. Verify all such keys in one marker-index scan.
				missingMarkers[string(key)] = struct{}{}
				relations[outpoint] = &sweepInputRelation{}
				continue
			}
			if !tagged {
				return ErrSweepOfferUnresolved
			}
			marker, err := decodeSweepOffer(outpoint, encoded)
			if err != nil {
				return err
			}
			if marker.Generation != admission.Generation ||
				marker.AdmissionToken != admission.Token {

				return ErrSweepOfferUnresolved
			}
			if attempt != nil && *marker != canonical[outpoint].marker {
				return ErrSweepOfferUnresolved
			}
			relations[outpoint] = &sweepInputRelation{marker: marker}
			matched++
		}
		if matched != len(declared) {
			return ErrSweepOfferUnresolved
		}
		if len(missingMarkers) != 0 {
			err := markerBucket.ForEach(func(key, _ []byte) error {
				if _, found := missingMarkers[string(key)]; found {
					return ErrSweepOfferUnresolved
				}
				return nil
			})
			if err != nil {
				return err
			}
		}
		if err := ns.scanSweepInputIndexesBatch(
			dbtx, relations,
		); err != nil {
			return err
		}
		for _, relation := range relations {
			if relation.marker == nil {
				continue
			}
			if err := ns.validateCurrentSweepOffer(
				dbtx, relation.marker,
			); err != nil {
				return err
			}
			if attempt != nil {
				expected := canonical[relation.marker.OutPoint]
				kidKey, err := prefixOutputKey(
					kndrPrefix, relation.marker.OutPoint,
				)
				if err != nil {
					return err
				}
				chanBucket := ns.getChannelBucketWrite(
					dbtx, &relation.marker.ChanPoint,
				)
				if chanBucket == nil || !bytes.Equal(
					chanBucket.Get(kidKey), expected.kidBytes,
				) {
					return ErrSweepOfferUnresolved
				}
			}
		}
		return sweep.RecordLinkedPublishIntentInTx(
			dbtx, signedTx, admissions,
		)
	}, func() {})
	if err != nil {
		return err
	}
	if attempt != nil {
		if err := ns.checkCanonicalOffers(canonicalBatch); err != nil {
			return err
		}
		if ns.taggedSuspended.Load() {
			return ErrSweepOfferUnresolved
		}
		key, err := outboundTxKey(signedTx)
		if err != nil {
			return err
		}
		markers := make(map[string]struct{}, len(declared))
		for outpoint := range declared {
			markerKey, err := sweepOfferOutpointKey(outpoint)
			if err != nil {
				return err
			}
			markers[string(markerKey)] = struct{}{}
		}
		if err := ns.openOutboundAuthority(
			key, markers, canonicalBatch,
		); err != nil {
			return err
		}
		defer ns.closeOutboundAuthority(key)
		if ns.taggedSuspended.Load() {
			return ErrSweepOfferUnresolved
		}
		return attempt(signedTx.Copy())
	}
	return nil
}

// validateCurrentSweepOffer requires the exact kindergarten bytes and class
// index that the marker originally described. It does not query the chain.
func (ns *NurseryStore) validateCurrentSweepOffer(dbtx kvdb.RwTx,
	marker *NurserySweepOffer) error {

	key, err := prefixOutputKey(kndrPrefix, marker.OutPoint)
	if err != nil {
		return err
	}
	chanBucket := ns.getChannelBucketWrite(dbtx, &marker.ChanPoint)
	if chanBucket == nil {
		return ErrSweepOfferUnresolved
	}
	encodedKid := chanBucket.Get(key)
	if encodedKid == nil || sha256.Sum256(encodedKid) != marker.KidDigest {
		return ErrSweepOfferUnresolved
	}
	var kid kidOutput
	if err := kid.Decode(bytes.NewReader(encodedKid)); err != nil {
		return err
	}
	if kid.OutPoint() != marker.OutPoint ||
		kid.OriginChanPoint() == nil ||
		*kid.OriginChanPoint() != marker.ChanPoint ||
		kid.ConfHeight() != marker.ConfHeight {

		return ErrSweepOfferUnresolved
	}
	heightBucket := ns.getHeightChanBucketWrite(
		dbtx, marker.ClassHeight, &marker.ChanPoint,
	)
	if heightBucket == nil || heightBucket.Get(key) == nil {
		return ErrSweepOfferUnresolved
	}
	return nil
}

type sweepInputRelation struct {
	marker        *NurserySweepOffer
	expectedChan  []byte
	channelCount  int
	maturityCount int
}

type sweepIndexTarget struct {
	relation *sweepInputRelation
	state    int
}

// scanSweepInputIndexesBatch visits each index once for the complete signed
// batch. A relation without a marker must have no nursery state. A marked
// relation must have exactly one kindergarten row in the expected channel and
// maturity class, with no conflicting rows in any other state or class.
func (ns *NurseryStore) scanSweepInputIndexesBatch(dbtx kvdb.RTx,
	relations map[wire.OutPoint]*sweepInputRelation) error {

	chainBucket := dbtx.ReadBucket(ns.pfxChainKey)
	if chainBucket == nil {
		return ErrSweepOfferUnresolved
	}
	chanIndex := chainBucket.NestedReadBucket(channelIndexKey)
	heightIndex := chainBucket.NestedReadBucket(heightIndexKey)
	if chanIndex == nil || heightIndex == nil {
		return ErrSweepOfferUnresolved
	}
	lookup := make(map[[40]byte]sweepIndexTarget, 4*len(relations))
	for outpoint, relation := range relations {
		if relation.marker != nil {
			var err error
			relation.expectedChan, err = sweepOfferOutpointKey(
				relation.marker.ChanPoint,
			)
			if err != nil {
				return err
			}
		}
		for state, prefix := range [][]byte{
			cribPrefix, psclPrefix, kndrPrefix, gradPrefix,
		} {
			encoded, err := prefixOutputKey(prefix, outpoint)
			if err != nil {
				return err
			}
			if len(encoded) != 40 {
				return ErrSweepOfferUnresolved
			}
			var key [40]byte
			copy(key[:], encoded)
			lookup[key] = sweepIndexTarget{relation, state}
		}
	}
	record := func(key, value, chanBytes []byte, height uint32,
		maturity bool) error {

		if len(key) != 40 {
			return nil
		}
		var encoded [40]byte
		copy(encoded[:], key)
		target, found := lookup[encoded]
		if !found {
			return nil
		}
		relation := target.relation
		if value == nil || relation.marker == nil || target.state != 2 ||
			!bytes.Equal(chanBytes, relation.expectedChan) ||
			(maturity && height != relation.marker.ClassHeight) {

			return ErrSweepOfferUnresolved
		}
		if maturity {
			relation.maturityCount++
			if relation.maturityCount != 1 {
				return ErrSweepOfferUnresolved
			}
		} else {
			relation.channelCount++
			if relation.channelCount != 1 {
				return ErrSweepOfferUnresolved
			}
		}
		return nil
	}
	err := chanIndex.ForEach(func(chanBytes, value []byte) error {
		if len(chanBytes) != 36 || value != nil {
			return ErrSweepOfferUnresolved
		}
		bucket := chanIndex.NestedReadBucket(chanBytes)
		if bucket == nil {
			return ErrSweepOfferUnresolved
		}
		return bucket.ForEach(func(key, value []byte) error {
			return record(key, value, chanBytes, 0, false)
		})
	})
	if err != nil {
		return err
	}
	err = heightIndex.ForEach(func(heightBytes, value []byte) error {
		if len(heightBytes) != 4 || value != nil {
			return ErrSweepOfferUnresolved
		}
		heightBucket := heightIndex.NestedReadBucket(heightBytes)
		if heightBucket == nil {
			return ErrSweepOfferUnresolved
		}
		return heightBucket.ForEach(func(chanBytes, value []byte) error {
			if value != nil {
				// The pre-journal nursery kept this leaf beside
				// height-channel buckets.
				if bytes.Equal(chanBytes,
					[]byte("finalized-kndr-txn")) {

					return nil
				}
				return ErrSweepOfferUnresolved
			}
			if len(chanBytes) != 36 {
				return ErrSweepOfferUnresolved
			}
			bucket := heightBucket.NestedReadBucket(chanBytes)
			if bucket == nil {
				return ErrSweepOfferUnresolved
			}
			return bucket.ForEach(func(key, value []byte) error {
				return record(key, value, chanBytes,
					byteOrder.Uint32(heightBytes), true)
			})
		})
	})
	if err != nil {
		return err
	}
	for _, relation := range relations {
		if relation.marker != nil && (relation.channelCount != 1 ||
			relation.maturityCount != 1) {

			return ErrSweepOfferUnresolved
		}
	}
	return nil
}

// CheckNoSweepOffers validates the marker index and refuses startup while any
// may-have-been-offered output lacks a publication/reorg reconciliation path.
// It must run before the wallet or publisher can rebroadcast transactions.
func (ns *NurseryStore) CheckNoSweepOffers() error {
	var count uint64
	err := kvdb.View(ns.db, func(tx kvdb.RTx) error {
		chainBucket := tx.ReadBucket(ns.pfxChainKey)
		if chainBucket == nil {
			return nil
		}
		markerBucket := chainBucket.NestedReadBucket(sweepOfferIndexKey)
		if markerBucket == nil {
			return chainBucket.ForEach(func(key, _ []byte) error {
				if bytes.Equal(key, sweepOfferIndexKey) {
					return fmt.Errorf("nursery sweep offer index is not a bucket")
				}
				return nil
			})
		}
		return markerBucket.ForEach(func(key, value []byte) error {
			if len(key) != 36 || value == nil {
				return fmt.Errorf("invalid nursery sweep offer index entry")
			}
			var outpoint wire.OutPoint
			if err := graphdb.ReadOutpoint(
				bytes.NewReader(key), &outpoint,
			); err != nil {
				return err
			}
			if _, err := decodeSweepOffer(outpoint, value); err != nil {
				return err
			}
			count++
			return nil
		})
	}, func() { count = 0 })
	if err != nil {
		return err
	}
	if count != 0 {
		return fmt.Errorf("%w: %d marker(s) need reconciliation",
			ErrSweepOfferUnresolved, count)
	}
	return nil
}

func outboundTxKey(txn *wire.MsgTx) (string, error) {
	var encoded bytes.Buffer
	if err := txn.Serialize(&encoded); err != nil {
		return "", err
	}
	return encoded.String(), nil
}

// openOutboundAuthority registers one exact journaled transaction only while
// its current-store offer read lock is held. Duplicate upper attempts are
// refused; multiple lower-level sends can still use the one authorization.
func (ns *NurseryStore) openOutboundAuthority(key string,
	markers map[string]struct{}, offers []canonicalNurseryOffer) error {

	ns.authMu.Lock()
	defer ns.authMu.Unlock()
	if ns.outboundAuth == nil {
		ns.outboundAuth = make(map[string]*nurseryOutboundAuthority)
	}
	if _, exists := ns.outboundAuth[key]; exists {
		return ErrSweepOfferUnresolved
	}
	ns.outboundAuth[key] = &nurseryOutboundAuthority{
		markers: markers,
		offers:  offers,
		drained: make(chan struct{}),
	}
	return nil
}

// closeOutboundAuthority prevents new sends and waits for every already
// admitted Core RPC before its caller releases offerMu.RLock. A retirement
// writer therefore cannot overtake a send admitted by that current attempt.
func (ns *NurseryStore) closeOutboundAuthority(key string) {
	ns.authMu.Lock()
	authority := ns.outboundAuth[key]
	authority.closing = true
	if authority.sends == 0 {
		delete(ns.outboundAuth, key)
		ns.authMu.Unlock()
		return
	}
	drained := authority.drained
	ns.authMu.Unlock()
	<-drained
	ns.authMu.Lock()
	delete(ns.outboundAuth, key)
	ns.authMu.Unlock()
}

func (ns *NurseryStore) releaseAuthorizedOutbound(
	authority *nurseryOutboundAuthority) {

	ns.authMu.Lock()
	authority.sends--
	if authority.closing && authority.sends == 0 {
		close(authority.drained)
	}
	ns.authMu.Unlock()
	ns.outboundMu.RUnlock()
}

// BeginOutbound permits unmarked Core sends and exact current journaled
// single-transaction attempts. Its release holds marker creation behind the
// RPC; an authorized tagged send also holds offer retirement behind the RPC.
// Production tagged publication remains disabled until its publisher callback
// and cold-rebroadcast reconciliation are connected.
func (ns *NurseryStore) BeginOutbound(txns []*wire.MsgTx) (func(), error) {
	if len(txns) == 0 {
		return nil, ErrSweepOfferUnresolved
	}
	inputs := make(map[string]struct{})
	for _, txn := range txns {
		if txn == nil || len(txn.TxIn) == 0 {
			return nil, ErrSweepOfferUnresolved
		}
		for _, input := range txn.TxIn {
			if input == nil {
				return nil, ErrSweepOfferUnresolved
			}
			key, err := sweepOfferOutpointKey(input.PreviousOutPoint)
			if err != nil {
				return nil, err
			}
			inputs[string(key)] = struct{}{}
		}
	}

	// Marker writers hold the exclusive lock through their DB update. Keep
	// this read lock after the scan so a marker cannot appear during the RPC.
	// This method never takes offerMu: the linked-intent callback holds its
	// read side, and a waiting writer would make a recursive read deadlock.
	ns.outboundMu.RLock()
	markedInputs := make(map[string]struct{})
	err := kvdb.View(ns.db, func(tx kvdb.RTx) error {
		chainBucket := tx.ReadBucket(ns.pfxChainKey)
		if chainBucket == nil {
			return nil
		}
		markerBucket := chainBucket.NestedReadBucket(sweepOfferIndexKey)
		if markerBucket == nil {
			return chainBucket.ForEach(func(key, _ []byte) error {
				if bytes.Equal(key, sweepOfferIndexKey) {
					return fmt.Errorf("%w: marker index is not a bucket",
						ErrSweepOfferUnresolved)
				}
				return nil
			})
		}
		return markerBucket.ForEach(func(key, value []byte) error {
			if len(key) != 36 || value == nil {
				return fmt.Errorf("%w: invalid marker index entry",
					ErrSweepOfferUnresolved)
			}
			var outpoint wire.OutPoint
			if err := graphdb.ReadOutpoint(
				bytes.NewReader(key), &outpoint,
			); err != nil {
				return fmt.Errorf("%w: %v", ErrSweepOfferUnresolved,
					err)
			}
			if _, err := decodeSweepOffer(outpoint, value); err != nil {
				return fmt.Errorf("%w: %v", ErrSweepOfferUnresolved,
					err)
			}
			if _, marked := inputs[string(key)]; marked {
				markedInputs[string(key)] = struct{}{}
			}
			return nil
		})
	}, func() {})
	if err != nil {
		ns.outboundMu.RUnlock()
		return nil, err
	}
	if len(txns) == 1 {
		key, err := outboundTxKey(txns[0])
		if err != nil {
			ns.outboundMu.RUnlock()
			return nil, err
		}
		ns.authMu.Lock()
		authority := ns.outboundAuth[key]
		if authority != nil {
			valid := !authority.closing &&
				!ns.taggedSuspended.Load() &&
				len(authority.markers) == len(markedInputs)
			if valid {
				for marker := range authority.markers {
					if _, found := markedInputs[marker]; !found {
						valid = false
						break
					}
				}
			}
			if !valid {
				ns.authMu.Unlock()
				ns.outboundMu.RUnlock()
				return nil, ErrSweepOfferUnresolved
			}
			authority.sends++
			ns.authMu.Unlock()
			if err := ns.checkCanonicalOffers(authority.offers); err != nil {
				ns.releaseAuthorizedOutbound(authority)
				return nil, err
			}
			if ns.taggedSuspended.Load() {
				ns.releaseAuthorizedOutbound(authority)
				return nil, ErrSweepOfferUnresolved
			}
			return func() {
				ns.releaseAuthorizedOutbound(authority)
			}, nil
		}
		ns.authMu.Unlock()
	}
	if len(markedInputs) != 0 {
		ns.outboundMu.RUnlock()
		return nil, ErrSweepOfferUnresolved
	}
	return ns.outboundMu.RUnlock, nil
}

// Incubate persists the beginning of the incubation process for the
// CSV-delayed outputs (commitment and incoming HTLC's), commitment output and
// a list of outgoing two-stage htlc outputs.
func (ns *NurseryStore) Incubate(kids []kidOutput, babies []babyOutput) error {
	return kvdb.Update(ns.db, func(tx kvdb.RwTx) error {
		// If we have any kid outputs to incubate, then we'll attempt
		// to add each of them to the nursery store. Any duplicate
		// outputs will be ignored.
		for _, kid := range kids {
			if err := ns.enterPreschool(tx, &kid); err != nil {
				return err
			}
		}

		// Next, we'll Add all htlc outputs to the crib bucket.
		// Similarly, we'll ignore any outputs that have already been
		// inserted.
		for _, baby := range babies {
			if err := ns.enterCrib(tx, &baby); err != nil {
				return err
			}
		}

		return nil
	}, func() {})
}

// CribToKinder atomically moves a babyOutput in the crib bucket to the
// kindergarten bucket. The now mature kidOutput contained in the babyOutput
// will be stored as it waits out the kidOutput's CSV delay.
func (ns *NurseryStore) CribToKinder(bby *babyOutput) error {
	return kvdb.Update(ns.db, func(tx kvdb.RwTx) error {
		if err := ns.rejectUnresolvedSweepOffer(
			tx, bby.OutPoint(),
		); err != nil {
			return err
		}

		// First, retrieve or create the channel bucket corresponding to
		// the baby output's origin channel point.
		chanPoint := bby.OriginChanPoint()
		chanBucket, err := ns.createChannelBucket(tx, chanPoint)
		if err != nil {
			return err
		}

		// The babyOutput should currently be stored in the crib bucket.
		// So, we create a key that prefixes the babyOutput's outpoint
		// with the crib prefix, allowing us to reference it in the
		// store.
		pfxOutputKey, err := prefixOutputKey(cribPrefix, bby.OutPoint())
		if err != nil {
			return err
		}

		// Since the babyOutput is being moved to the kindergarten
		// bucket, we remove the entry from the channel bucket under the
		// crib-prefixed outpoint key.
		if err := chanBucket.Delete(pfxOutputKey); err != nil {
			return err
		}

		// Remove the crib output's entry in the height index.
		err = ns.removeOutputFromHeight(tx, bby.expiry, chanPoint,
			pfxOutputKey)
		if err != nil {
			return err
		}

		// Since we are moving this output from the crib bucket to the
		// kindergarten bucket, we overwrite the existing prefix of this
		// key with the kindergarten prefix.
		copy(pfxOutputKey, kndrPrefix)

		// Now, serialize babyOutput's encapsulated kidOutput such that
		// it can be written to the channel bucket under the new
		// kindergarten-prefixed key.
		var kidBuffer bytes.Buffer
		if err := bby.kidOutput.Encode(&kidBuffer); err != nil {
			return err
		}
		kidBytes := kidBuffer.Bytes()

		// Persist the serialized kidOutput under the
		// kindergarten-prefixed outpoint key.
		if err := chanBucket.Put(pfxOutputKey, kidBytes); err != nil {
			return err
		}

		// Now, compute the height at which this kidOutput's CSV delay
		// will expire.  This is done by adding the required delay to
		// the block height at which the output was confirmed.
		maturityHeight := bby.ConfHeight() + bby.BlocksToMaturity()

		// Retrieve or create a height-channel bucket corresponding to
		// the kidOutput's maturity height.
		hghtChanBucketCsv, err := ns.createHeightChanBucket(tx,
			maturityHeight, chanPoint)
		if err != nil {
			return err
		}

		utxnLog.Tracef("Transitioning (crib -> baby) output for "+
			"chan_point=%v at height_index=%v", chanPoint,
			maturityHeight)

		// Register the kindergarten output's prefixed output key in the
		// height-channel bucket corresponding to its maturity height.
		// This informs the utxo nursery that it should attempt to spend
		// this output when the blockchain reaches the maturity height.
		return hghtChanBucketCsv.Put(pfxOutputKey, []byte{})
	}, func() {})
}

// PreschoolToKinder atomically moves a kidOutput from the preschool bucket to
// the kindergarten bucket. This transition should be executed after receiving
// confirmation of the preschool output's commitment transaction.
func (ns *NurseryStore) PreschoolToKinder(kid *kidOutput,
	lastGradHeight uint32) error {

	return kvdb.Update(ns.db, func(tx kvdb.RwTx) error {
		if err := ns.rejectUnresolvedSweepOffer(
			tx, kid.OutPoint(),
		); err != nil {
			return err
		}

		// Create or retrieve the channel bucket corresponding to the
		// kid output's origin channel point.
		chanPoint := kid.OriginChanPoint()
		chanBucket, err := ns.createChannelBucket(tx, chanPoint)
		if err != nil {
			return err
		}

		// First, we will attempt to remove the existing serialized
		// output from the channel bucket, where the kid's outpoint will
		// be prefixed by a preschool prefix.

		// Generate the key of existing serialized kid output by
		// prefixing its outpoint with the preschool prefix...
		pfxOutputKey, err := prefixOutputKey(psclPrefix, kid.OutPoint())
		if err != nil {
			return err
		}

		// And remove the old serialized output from the database.
		if err := chanBucket.Delete(pfxOutputKey); err != nil {
			return err
		}

		// Next, we will write the provided kid outpoint to the channel
		// bucket, using a key prefixed by the kindergarten prefix.

		// Convert the preschool prefix key into a kindergarten key for
		// the same outpoint.
		copy(pfxOutputKey, kndrPrefix)

		// Reserialize the kid here to capture any differences in the
		// new and old kid output, such as the confirmation height.
		var kidBuffer bytes.Buffer
		if err := kid.Encode(&kidBuffer); err != nil {
			return err
		}
		kidBytes := kidBuffer.Bytes()

		// And store the kid output in its channel bucket using the
		// kindergarten prefixed key.
		if err := chanBucket.Put(pfxOutputKey, kidBytes); err != nil {
			return err
		}

		// If this output has an absolute time lock, then we'll set the
		// maturity height directly.
		var maturityHeight uint32
		if kid.BlocksToMaturity() == 0 {
			maturityHeight = kid.absoluteMaturity
		} else {
			// Otherwise, since the CSV delay on the kid output has
			// now begun ticking, we must insert a record of in the
			// height index to remind us to revisit this output
			// once it has fully matured.
			//
			// Compute the maturity height, by adding the output's
			// CSV delay to its confirmation height.
			maturityHeight = kid.ConfHeight() + kid.BlocksToMaturity()
		}

		if maturityHeight <= lastGradHeight {
			utxnLog.Debugf("Late Registration for kid output=%v "+
				"detected: class_height=%v, "+
				"last_graduated_height=%v", kid.OutPoint(),
				maturityHeight, lastGradHeight)

			maturityHeight = lastGradHeight + 1
		}

		utxnLog.Infof("Transitioning (crib -> kid) output for "+
			"chan_point=%v at height_index=%v", chanPoint,
			maturityHeight)

		// Create or retrieve the height-channel bucket for this
		// channel. This method will first create a height bucket for
		// the given maturity height if none exists.
		hghtChanBucket, err := ns.createHeightChanBucket(tx,
			maturityHeight, chanPoint)
		if err != nil {
			return err
		}

		// Finally, we touch a key in the height-channel created above.
		// The key is named using a kindergarten prefixed key, signaling
		// that this CSV delayed output will be ready to broadcast at
		// the maturity height, after a brief period of incubation.
		return hghtChanBucket.Put(pfxOutputKey, []byte{})
	}, func() {})
}

// RevertKinderToPreschool returns a preschool-derived output to its
// unconfirmed state after a reorg. The height index is searched rather than
// derived from the kid's confirmation height because late registration can
// schedule an output at a later height. The channel record and exactly one
// height-index entry must agree, or the transaction fails closed.
func (ns *NurseryStore) RevertKinderToPreschool(chanPoint,
	outpoint *wire.OutPoint) error {

	ns.offerMu.Lock()
	defer ns.offerMu.Unlock()
	ns.retireCurrentOfferLocked(*outpoint)
	return kvdb.Update(ns.db, func(tx kvdb.RwTx) error {
		if err := ns.rejectUnresolvedSweepOffer(
			tx, *outpoint,
		); err != nil {
			return err
		}

		chanBucket := ns.getChannelBucketWrite(tx, chanPoint)
		if chanBucket == nil {
			return ErrContractNotFound
		}

		kinderKey, err := prefixOutputKey(kndrPrefix, *outpoint)
		if err != nil {
			return err
		}
		preschoolKey, err := prefixOutputKey(psclPrefix, *outpoint)
		if err != nil {
			return err
		}
		chainBucket := tx.ReadWriteBucket(ns.pfxChainKey)
		heightIndex := chainBucket.NestedReadWriteBucket(heightIndexKey)
		var chanBuffer bytes.Buffer
		if err := graphdb.WriteOutpoint(&chanBuffer, chanPoint); err != nil {
			return err
		}
		chanBytes := chanBuffer.Bytes()

		var classHeight uint32
		matches := 0
		if heightIndex != nil {
			err = heightIndex.ForEach(func(heightBytes, value []byte) error {
				if len(heightBytes) != 4 || value != nil {
					return nil
				}
				heightBucket := heightIndex.NestedReadWriteBucket(heightBytes)
				if heightBucket == nil {
					return fmt.Errorf("nursery height bucket absent")
				}
				heightChan := heightBucket.NestedReadWriteBucket(chanBytes)
				if heightChan != nil && heightChan.Get(kinderKey) != nil {
					classHeight = byteOrder.Uint32(heightBytes)
					matches++
				}
				return nil
			})
			if err != nil {
				return err
			}
		}

		encoded := chanBucket.Get(kinderKey)
		if encoded == nil {
			// A duplicate disconnect notification is harmless only if the
			// same output is already parked without a confirmation.
			parked := chanBucket.Get(preschoolKey)
			if parked == nil {
				return ErrContractNotFound
			}
			var kid kidOutput
			if err := kid.Decode(bytes.NewReader(parked)); err != nil {
				return err
			}
			if kid.OutPoint() != *outpoint ||
				*kid.OriginChanPoint() != *chanPoint ||
				kid.ConfHeight() != 0 || matches != 0 {

				return fmt.Errorf("parked output %v has invalid state or index",
					outpoint)
			}
			return nil
		}
		if chanBucket.Get(preschoolKey) != nil {
			return fmt.Errorf("output %v exists in two nursery states", outpoint)
		}

		var kid kidOutput
		if err := kid.Decode(bytes.NewReader(encoded)); err != nil {
			return err
		}
		if kid.OutPoint() != *outpoint ||
			*kid.OriginChanPoint() != *chanPoint ||
			kid.ConfHeight() == 0 {

			return fmt.Errorf("kindergarten output %v has invalid state",
				outpoint)
		}

		// Timeout second-stage outputs came from a crib, whose signed
		// timeout transaction is not retained in the kid record. They
		// require a separate rollback transition.
		switch kid.WitnessType() {
		case input.HtlcOfferedTimeoutSecondLevel,
			input.TaprootHtlcOfferedTimeoutSecondLevel,
			input.TaprootHtlcOfferedTimeoutSecondLevelFinal:

			return fmt.Errorf("crib-derived output %v cannot become preschool",
				outpoint)
		}

		if matches != 1 {
			return fmt.Errorf("output %v has %d maturity indexes",
				outpoint, matches)
		}

		if err := ns.removeOutputFromHeight(
			tx, classHeight, chanPoint, kinderKey,
		); err != nil {
			return err
		}
		kid.SetConfHeight(0)
		var kidBuffer bytes.Buffer
		if err := kid.Encode(&kidBuffer); err != nil {
			return err
		}
		if err := chanBucket.Delete(kinderKey); err != nil {
			return err
		}
		return chanBucket.Put(preschoolKey, kidBuffer.Bytes())
	}, func() {})
}

// ErrStaleNurserySweep indicates that a sweep result refers to an output
// which has since moved to another nursery state or maturity class.
var ErrStaleNurserySweep = errors.New("stale nursery sweep result")

// GraduateKinder atomically moves an output at the provided height into the
// graduated status. This involves removing the kindergarten entries from both
// the height and channel indexes. The height bucket will be opportunistically
// pruned from the height index as outputs are removed.
func (ns *NurseryStore) GraduateKinder(height uint32, kid *kidOutput) error {
	ns.offerMu.Lock()
	defer ns.offerMu.Unlock()
	ns.retireCurrentOfferLocked(kid.OutPoint())
	return kvdb.Update(ns.db, func(tx kvdb.RwTx) error {
		// For the kindergarten output, delete its entry from the
		// height and channel index, and create a new grad output in the
		// channel index.
		outpoint := kid.OutPoint()
		chanPoint := kid.OriginChanPoint()

		// Construct the key under which the output is
		// currently stored height and channel indexes.
		pfxOutputKey, err := prefixOutputKey(kndrPrefix,
			outpoint)
		if err != nil {
			return err
		}
		chanBucket := ns.getChannelBucketWrite(tx, chanPoint)
		if chanBucket == nil {
			return ErrContractNotFound
		}
		encoded := chanBucket.Get(pfxOutputKey)
		if encoded == nil {
			gradKey, err := prefixOutputKey(gradPrefix, outpoint)
			if err != nil {
				return err
			}
			if chanBucket.Get(gradKey) != nil {
				return nil
			}
			return ErrStaleNurserySweep
		}
		var expected bytes.Buffer
		if err := kid.Encode(&expected); err != nil {
			return err
		}
		if !bytes.Equal(encoded, expected.Bytes()) {
			return ErrStaleNurserySweep
		}

		hghtBucket := ns.getHeightBucket(tx, height)
		if hghtBucket == nil {
			return ErrStaleNurserySweep
		}
		var chanBuffer bytes.Buffer
		if err := graphdb.WriteOutpoint(&chanBuffer, chanPoint); err != nil {
			return err
		}
		hghtChan := hghtBucket.NestedReadBucket(chanBuffer.Bytes())
		if hghtChan == nil || hghtChan.Get(pfxOutputKey) == nil {
			return ErrStaleNurserySweep
		}

		// Remove the grad output's entry in the height
		// index.
		err = ns.removeOutputFromHeight(tx, height,
			chanPoint, pfxOutputKey)
		if err != nil {
			return err
		}

		// Remove previous output with kindergarten
		// prefix.
		err = chanBucket.Delete(pfxOutputKey)
		if err != nil {
			return err
		}

		// Convert kindergarten key to graduate key.
		copy(pfxOutputKey, gradPrefix)

		var gradBuffer bytes.Buffer
		if err := kid.Encode(&gradBuffer); err != nil {
			return err
		}

		// Insert serialized output into channel bucket
		// using graduate-prefixed key.
		return chanBucket.Put(pfxOutputKey,
			gradBuffer.Bytes())
	}, func() {})
}

// FetchClass returns a list of babyOutputs in the crib bucket whose CLTV
// delay expires at the provided block height.
// FetchClass returns a list of the kindergarten and crib outputs whose timeouts
// are expiring
func (ns *NurseryStore) FetchClass(
	height uint32) ([]kidOutput, []babyOutput, error) { // nolint:revive

	// Construct list of all crib and kindergarten outputs that need to be
	// processed at the provided block height.
	var kids []kidOutput
	var babies []babyOutput
	if err := kvdb.View(ns.db, func(tx kvdb.RTx) error {
		// Append each crib output to our list of babyOutputs.
		if err := ns.forEachHeightPrefix(tx, cribPrefix, height,
			func(buf []byte) error {

				// We will attempt to deserialize all outputs
				// stored with the crib prefix into babyOutputs,
				// since this is the expected type that would
				// have been serialized previously.
				var baby babyOutput
				babyReader := bytes.NewReader(buf)
				if err := baby.Decode(babyReader); err != nil {
					return err
				}

				babies = append(babies, baby)

				return nil

			},
		); err != nil {
			return err
		}

		// Append each kindergarten output to our list of kidOutputs.
		return ns.forEachHeightPrefix(tx, kndrPrefix, height,
			func(buf []byte) error {
				// We will attempt to deserialize all outputs
				// stored with the kindergarten prefix into
				// kidOutputs, since this is the expected type
				// that would have been serialized previously.
				var kid kidOutput
				kidReader := bytes.NewReader(buf)
				if err := kid.Decode(kidReader); err != nil {
					return err
				}

				kids = append(kids, kid)

				return nil

			})

	}, func() {
		kids = nil
		babies = nil
	}); err != nil {
		return nil, nil, err
	}

	return kids, babies, nil
}

// FetchPreschools returns a list of all outputs currently stored in the
// preschool bucket.
func (ns *NurseryStore) FetchPreschools() ([]kidOutput, error) { // nolint:revive
	var kids []kidOutput
	if err := kvdb.View(ns.db, func(tx kvdb.RTx) error {
		// Retrieve the existing chain bucket for this nursery store.
		chainBucket := tx.ReadBucket(ns.pfxChainKey)
		if chainBucket == nil {
			return nil
		}

		// Load the existing channel index from the chain bucket.
		chanIndex := chainBucket.NestedReadBucket(channelIndexKey)
		if chanIndex == nil {
			return nil
		}

		// Construct a list of all channels in the channel index that
		// are currently being tracked by the nursery store.
		var activeChannels [][]byte
		if err := chanIndex.ForEach(func(chanBytes, _ []byte) error {
			activeChannels = append(activeChannels, chanBytes)
			return nil
		}); err != nil {
			return err
		}

		// Iterate over all of the accumulated channels, and do a prefix
		// scan inside of each channel bucket. Each output found that
		// has a preschool prefix will be deserialized into a kidOutput,
		// and added to our list of preschool outputs to return to the
		// caller.
		for _, chanBytes := range activeChannels {
			// Retrieve the channel bucket associated with this
			// channel.
			chanBucket := chanIndex.NestedReadBucket(chanBytes)
			if chanBucket == nil {
				continue
			}

			// All of the outputs of interest will start with the
			// "pscl" prefix. So, we will perform a prefix scan of
			// the channel bucket to efficiently enumerate all the
			// desired outputs.
			c := chanBucket.ReadCursor()
			for k, v := c.Seek(psclPrefix); bytes.HasPrefix(
				k, psclPrefix); k, v = c.Next() {

				// Deserialize each output as a kidOutput, since
				// this should have been the type that was
				// serialized when it was written to disk.
				var psclOutput kidOutput
				psclReader := bytes.NewReader(v)
				err := psclOutput.Decode(psclReader)
				if err != nil {
					return err
				}

				// Add the deserialized output to our list of
				// preschool outputs.
				kids = append(kids, psclOutput)
			}
		}

		return nil
	}, func() {
		kids = nil
	}); err != nil {
		return nil, err
	}

	return kids, nil
}

// HeightsBelowOrEqual returns a slice of all non-empty heights in the height
// index at or below the provided upper bound.
func (ns *NurseryStore) HeightsBelowOrEqual(height uint32) ([]uint32, error) {
	var activeHeights []uint32
	err := kvdb.View(ns.db, func(tx kvdb.RTx) error {
		// Ensure that the chain bucket for this nursery store exists.
		chainBucket := tx.ReadBucket(ns.pfxChainKey)
		if chainBucket == nil {
			return nil
		}

		// Ensure that the height index has been properly initialized for this
		// chain.
		hghtIndex := chainBucket.NestedReadBucket(heightIndexKey)
		if hghtIndex == nil {
			return nil
		}

		// Serialize the provided height, as this will form the name of the
		// bucket.
		var lower, upper [4]byte
		byteOrder.PutUint32(upper[:], height)

		c := hghtIndex.ReadCursor()
		for k, _ := c.Seek(lower[:]); bytes.Compare(k, upper[:]) <= 0 &&
			len(k) == 4; k, _ = c.Next() {

			activeHeights = append(activeHeights, byteOrder.Uint32(k))
		}

		return nil
	}, func() {
		activeHeights = nil
	})
	if err != nil {
		return nil, err
	}

	return activeHeights, nil
}

// ForChanOutputs iterates over all outputs being incubated for a particular
// channel point. This method accepts a callback that allows the caller to
// process each key-value pair. The key will be a prefixed outpoint, and the
// value will be the serialized bytes for an output, whose type should be
// inferred from the key's prefix.
// NOTE: The callback should not modify the provided byte slices and is
// preferably non-blocking.
func (ns *NurseryStore) ForChanOutputs(chanPoint *wire.OutPoint,
	callback func([]byte, []byte) error, reset func()) error {

	return kvdb.View(ns.db, func(tx kvdb.RTx) error {
		return ns.forChanOutputs(tx, chanPoint, callback)
	}, reset)
}

// ListChannels returns all channels the nursery is currently tracking.
func (ns *NurseryStore) ListChannels() ([]wire.OutPoint, error) {
	var activeChannels []wire.OutPoint
	if err := kvdb.View(ns.db, func(tx kvdb.RTx) error {
		// Retrieve the existing chain bucket for this nursery store.
		chainBucket := tx.ReadBucket(ns.pfxChainKey)
		if chainBucket == nil {
			return nil
		}

		// Retrieve the existing channel index.
		chanIndex := chainBucket.NestedReadBucket(channelIndexKey)
		if chanIndex == nil {
			return nil
		}

		return chanIndex.ForEach(func(chanBytes, _ []byte) error {
			var chanPoint wire.OutPoint
			err := graphdb.ReadOutpoint(
				bytes.NewReader(chanBytes), &chanPoint,
			)
			if err != nil {
				return err
			}

			activeChannels = append(activeChannels, chanPoint)

			return nil
		})
	}, func() {
		activeChannels = nil
	}); err != nil {
		return nil, err
	}

	return activeChannels, nil
}

// IsMatureChannel determines the whether or not all of the outputs in a
// particular channel bucket have been marked as graduated.
func (ns *NurseryStore) IsMatureChannel(chanPoint *wire.OutPoint) (bool, error) {
	err := kvdb.View(ns.db, func(tx kvdb.RTx) error {
		chainBucket := tx.ReadBucket(ns.pfxChainKey)
		marked, err := hasUnresolvedSweepOfferForChannel(
			chainBucket, chanPoint,
		)
		if err != nil {
			return err
		}
		if marked {
			return ErrImmatureChannel
		}

		// Iterate over the contents of the channel bucket, computing
		// both total number of outputs, and those that have the grad
		// prefix.
		return ns.forChanOutputs(tx, chanPoint,
			func(pfxKey, _ []byte) error {
				if !bytes.HasPrefix(pfxKey, gradPrefix) {
					return ErrImmatureChannel
				}
				outpoint, err := stateOutpoint(pfxKey)
				if err != nil {
					return err
				}
				marked, err := hasUnresolvedSweepOffer(
					chainBucket, outpoint,
				)
				if err != nil {
					return err
				}
				if marked {
					return ErrImmatureChannel
				}
				return nil
			})

	}, func() {})
	if err != nil && err != ErrImmatureChannel {
		return false, err
	}

	return err == nil, nil
}

// ErrImmatureChannel signals a channel cannot be removed because not all of its
// outputs have graduated.
var ErrImmatureChannel = errors.New("cannot remove immature channel, " +
	"still has ungraduated outputs")

// RemoveChannel channel erases all entries from the channel bucket for the
// provided channel point.
// NOTE: The channel's entries in the height index are assumed to be removed.
func (ns *NurseryStore) RemoveChannel(chanPoint *wire.OutPoint) error {
	return kvdb.Update(ns.db, func(tx kvdb.RwTx) error {
		// Retrieve the existing chain bucket for this nursery store.
		chainBucket := tx.ReadWriteBucket(ns.pfxChainKey)
		if chainBucket == nil {
			return nil
		}
		marked, err := hasUnresolvedSweepOfferForChannel(
			chainBucket, chanPoint,
		)
		if err != nil {
			return err
		}
		if marked {
			return ErrSweepOfferUnresolved
		}

		// Retrieve the channel index stored in the chain bucket.
		chanIndex := chainBucket.NestedReadWriteBucket(channelIndexKey)
		if chanIndex == nil {
			return nil
		}

		// Serialize the provided channel point, such that we can delete
		// the mature channel bucket.
		var chanBuffer bytes.Buffer
		err = graphdb.WriteOutpoint(&chanBuffer, chanPoint)
		if err != nil {
			return err
		}
		chanBytes := chanBuffer.Bytes()

		err = ns.forChanOutputs(tx, chanPoint, func(k, v []byte) error {
			if !bytes.HasPrefix(k, gradPrefix) {
				return ErrImmatureChannel
			}

			// Construct a kindergarten prefixed key, since this
			// would have been the preceding state for a grad
			// output.
			kndrKey := make([]byte, len(k))
			copy(kndrKey, k)
			copy(kndrKey[:4], kndrPrefix)

			// Decode each to retrieve the output's maturity height.
			outpoint, err := stateOutpoint(k)
			if err != nil {
				return err
			}
			var kid kidOutput
			if err := kid.Decode(bytes.NewReader(v)); err != nil {
				return err
			}
			if kid.OutPoint() != outpoint ||
				*kid.OriginChanPoint() != *chanPoint {

				return fmt.Errorf("nursery graduate %v has mismatched identity",
					outpoint)
			}
			marked, err := hasUnresolvedSweepOffer(
				chainBucket, outpoint,
			)
			if err != nil {
				return err
			}
			if marked {
				return ErrSweepOfferUnresolved
			}

			maturityHeight := kid.ConfHeight() + kid.BlocksToMaturity()

			hghtBucket := ns.getHeightBucketWrite(tx, maturityHeight)
			if hghtBucket == nil {
				return nil
			}

			return removeBucketIfExists(hghtBucket, chanBytes)
		})
		if err != nil {
			return err
		}

		return removeBucketIfExists(chanIndex, chanBytes)
	}, func() {})
}

// Helper Methods

// enterCrib accepts a new htlc output that the nursery will incubate through
// its two-stage process of sweeping funds back to the user's wallet. These
// outputs are persisted in the nursery store in the crib state, and will be
// revisited after the first-stage output's CLTV has expired.
func (ns *NurseryStore) enterCrib(tx kvdb.RwTx, baby *babyOutput) error {
	if err := ns.rejectUnresolvedSweepOffer(tx, baby.OutPoint()); err != nil {
		return err
	}

	// First, retrieve or create the channel bucket corresponding to the
	// baby output's origin channel point.
	chanPoint := baby.OriginChanPoint()
	chanBucket, err := ns.createChannelBucket(tx, chanPoint)
	if err != nil {
		return err
	}

	// Since we are inserting this output into the crib bucket, we create a
	// key that prefixes the baby output's outpoint with the crib prefix.
	pfxOutputKey, err := prefixOutputKey(cribPrefix, baby.OutPoint())
	if err != nil {
		return err
	}

	// We'll first check that we don't already have an entry for this
	// output. If we do, then we can exit early.
	if rawBytes := chanBucket.Get(pfxOutputKey); rawBytes != nil {
		return nil
	}

	// Next, retrieve or create the height-channel bucket located in the
	// height bucket corresponding to the baby output's CLTV expiry height.

	// TODO: Handle late registration.
	hghtChanBucket, err := ns.createHeightChanBucket(tx,
		baby.expiry, chanPoint)
	if err != nil {
		return err
	}

	// Serialize the baby output so that it can be written to the
	// underlying key-value store.
	var babyBuffer bytes.Buffer
	if err := baby.Encode(&babyBuffer); err != nil {
		return err
	}
	babyBytes := babyBuffer.Bytes()

	// Now, insert the serialized output into its channel bucket under the
	// prefixed key created above.
	if err := chanBucket.Put(pfxOutputKey, babyBytes); err != nil {
		return err
	}

	// Finally, create a corresponding bucket in the height-channel bucket
	// for this crib output. The existence of this bucket indicates that
	// the serialized output can be retrieved from the channel bucket using
	// the same prefix key.
	return hghtChanBucket.Put(pfxOutputKey, []byte{})
}

// enterPreschool accepts a new commitment output that the nursery will incubate
// through a single stage before sweeping. Outputs are stored in the preschool
// bucket until the commitment transaction has been confirmed, at which point
// they will be moved to the kindergarten bucket.
func (ns *NurseryStore) enterPreschool(tx kvdb.RwTx, kid *kidOutput) error {
	if err := ns.rejectUnresolvedSweepOffer(tx, kid.OutPoint()); err != nil {
		return err
	}

	// First, retrieve or create the channel bucket corresponding to the
	// baby output's origin channel point.
	chanPoint := kid.OriginChanPoint()
	chanBucket, err := ns.createChannelBucket(tx, chanPoint)
	if err != nil {
		return err
	}

	// Since the kidOutput is being inserted into the preschool bucket, we
	// create a key that prefixes its outpoint with the preschool prefix.
	pfxOutputKey, err := prefixOutputKey(psclPrefix, kid.OutPoint())
	if err != nil {
		return err
	}

	// Serialize before checking duplicates. Only an exact replay of the
	// same preschool record can be ignored; a promoted or conflicting
	// outpoint must never gain a second nursery state.
	var kidBuffer bytes.Buffer
	if err := kid.Encode(&kidBuffer); err != nil {
		return err
	}
	kidBytes := kidBuffer.Bytes()
	chanKey, err := sweepOfferOutpointKey(*chanPoint)
	if err != nil {
		return err
	}
	stateKeys := make([][]byte, 0, 4)
	for _, prefix := range [][]byte{cribPrefix, psclPrefix, kndrPrefix,
		gradPrefix} {

		key, err := prefixOutputKey(prefix, kid.OutPoint())
		if err != nil {
			return err
		}
		stateKeys = append(stateKeys, key)
	}
	chainBucket := tx.ReadWriteBucket(ns.pfxChainKey)
	chanIndex := chainBucket.NestedReadWriteBucket(channelIndexKey)
	matches := 0
	err = chanIndex.ForEach(func(existingChanKey, value []byte) error {
		if value != nil {
			return nil
		}
		bucket := chanIndex.NestedReadWriteBucket(existingChanKey)
		if bucket == nil {
			return fmt.Errorf("nursery channel bucket absent")
		}
		for _, stateKey := range stateKeys {
			existing := bucket.Get(stateKey)
			if existing == nil {
				continue
			}
			matches++
			if !bytes.Equal(existingChanKey, chanKey) ||
				!bytes.Equal(stateKey, pfxOutputKey) ||
				!bytes.Equal(existing, kidBytes) {

				return fmt.Errorf("conflicting nursery output %v",
					kid.OutPoint())
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if matches > 1 {
		return fmt.Errorf("duplicate nursery output %v", kid.OutPoint())
	}
	if matches == 1 {
		return nil
	}

	return chanBucket.Put(pfxOutputKey, kidBytes)
}

// createChannelBucket creates or retrieves a channel bucket for the provided
// channel point.
func (ns *NurseryStore) createChannelBucket(tx kvdb.RwTx,
	chanPoint *wire.OutPoint) (kvdb.RwBucket, error) {

	// Ensure that the chain bucket for this nursery store exists.
	chainBucket, err := tx.CreateTopLevelBucket(ns.pfxChainKey)
	if err != nil {
		return nil, err
	}

	// Ensure that the channel index has been properly initialized for this
	// chain.
	chanIndex, err := chainBucket.CreateBucketIfNotExists(channelIndexKey)
	if err != nil {
		return nil, err
	}

	// Serialize the provided channel point, as this provides the name of
	// the channel bucket of interest.
	var chanBuffer bytes.Buffer
	if err := graphdb.WriteOutpoint(&chanBuffer, chanPoint); err != nil {
		return nil, err
	}

	// Finally, create or retrieve the channel bucket using the serialized
	// key.
	return chanIndex.CreateBucketIfNotExists(chanBuffer.Bytes())
}

// getChannelBucket retrieves an existing channel bucket from the nursery store,
// using the given channel point.  If the bucket does not exist, or any bucket
// along its path does not exist, a nil value is returned.
func (ns *NurseryStore) getChannelBucket(tx kvdb.RTx,
	chanPoint *wire.OutPoint) kvdb.RBucket {

	// Retrieve the existing chain bucket for this nursery store.
	chainBucket := tx.ReadBucket(ns.pfxChainKey)
	if chainBucket == nil {
		return nil
	}

	// Retrieve the existing channel index.
	chanIndex := chainBucket.NestedReadBucket(channelIndexKey)
	if chanIndex == nil {
		return nil
	}

	// Serialize the provided channel point and return the bucket matching
	// the serialized key.
	var chanBuffer bytes.Buffer
	if err := graphdb.WriteOutpoint(&chanBuffer, chanPoint); err != nil {
		return nil
	}

	return chanIndex.NestedReadBucket(chanBuffer.Bytes())
}

// getChannelBucketWrite retrieves an existing channel bucket from the nursery store,
// using the given channel point.  If the bucket does not exist, or any bucket
// along its path does not exist, a nil value is returned.
func (ns *NurseryStore) getChannelBucketWrite(tx kvdb.RwTx,
	chanPoint *wire.OutPoint) kvdb.RwBucket {

	// Retrieve the existing chain bucket for this nursery store.
	chainBucket := tx.ReadWriteBucket(ns.pfxChainKey)
	if chainBucket == nil {
		return nil
	}

	// Retrieve the existing channel index.
	chanIndex := chainBucket.NestedReadWriteBucket(channelIndexKey)
	if chanIndex == nil {
		return nil
	}

	// Serialize the provided channel point and return the bucket matching
	// the serialized key.
	var chanBuffer bytes.Buffer
	if err := graphdb.WriteOutpoint(&chanBuffer, chanPoint); err != nil {
		return nil
	}

	return chanIndex.NestedReadWriteBucket(chanBuffer.Bytes())
}

// createHeightBucket creates or retrieves an existing bucket from the height
// index, corresponding to the provided height.
func (ns *NurseryStore) createHeightBucket(tx kvdb.RwTx,
	height uint32) (kvdb.RwBucket, error) {

	// Ensure that the chain bucket for this nursery store exists.
	chainBucket, err := tx.CreateTopLevelBucket(ns.pfxChainKey)
	if err != nil {
		return nil, err
	}

	// Ensure that the height index has been properly initialized for this
	// chain.
	hghtIndex, err := chainBucket.CreateBucketIfNotExists(heightIndexKey)
	if err != nil {
		return nil, err
	}

	// Serialize the provided height, as this will form the name of the
	// bucket.
	var heightBytes [4]byte
	byteOrder.PutUint32(heightBytes[:], height)

	// Finally, create or retrieve the bucket in question.
	return hghtIndex.CreateBucketIfNotExists(heightBytes[:])
}

// getHeightBucketPath retrieves an existing height bucket from the nursery
// store, using the provided block height. If the bucket does not exist, or any
// bucket along its path does not exist, a nil value is returned.
func (ns *NurseryStore) getHeightBucketPath(tx kvdb.RTx,
	height uint32) (kvdb.RBucket, kvdb.RBucket) {

	// Retrieve the existing chain bucket for this nursery store.
	chainBucket := tx.ReadBucket(ns.pfxChainKey)
	if chainBucket == nil {
		return nil, nil
	}

	// Retrieve the existing channel index.
	hghtIndex := chainBucket.NestedReadBucket(heightIndexKey)
	if hghtIndex == nil {
		return nil, nil
	}

	// Serialize the provided block height and return the bucket matching
	// the serialized key.
	var heightBytes [4]byte
	byteOrder.PutUint32(heightBytes[:], height)

	return chainBucket, hghtIndex.NestedReadBucket(heightBytes[:])
}

// getHeightBucketPathWrite retrieves an existing height bucket from the nursery
// store, using the provided block height. If the bucket does not exist, or any
// bucket along its path does not exist, a nil value is returned.
func (ns *NurseryStore) getHeightBucketPathWrite(tx kvdb.RwTx,
	height uint32) (kvdb.RwBucket, kvdb.RwBucket) {

	// Retrieve the existing chain bucket for this nursery store.
	chainBucket := tx.ReadWriteBucket(ns.pfxChainKey)
	if chainBucket == nil {
		return nil, nil
	}

	// Retrieve the existing channel index.
	hghtIndex := chainBucket.NestedReadWriteBucket(heightIndexKey)
	if hghtIndex == nil {
		return nil, nil
	}

	// Serialize the provided block height and return the bucket matching
	// the serialized key.
	var heightBytes [4]byte
	byteOrder.PutUint32(heightBytes[:], height)

	return hghtIndex, hghtIndex.NestedReadWriteBucket(
		heightBytes[:],
	)
}

// getHeightBucket retrieves an existing height bucket from the nursery store,
// using the provided block height. If the bucket does not exist, or any bucket
// along its path does not exist, a nil value is returned.
func (ns *NurseryStore) getHeightBucket(tx kvdb.RTx,
	height uint32) kvdb.RBucket {

	_, hghtBucket := ns.getHeightBucketPath(tx, height)

	return hghtBucket
}

// getHeightBucketWrite retrieves an existing height bucket from the nursery store,
// using the provided block height. If the bucket does not exist, or any bucket
// along its path does not exist, a nil value is returned.
func (ns *NurseryStore) getHeightBucketWrite(tx kvdb.RwTx,
	height uint32) kvdb.RwBucket {

	_, hghtBucket := ns.getHeightBucketPathWrite(tx, height)

	return hghtBucket
}

// createHeightChanBucket creates or retrieves an existing height-channel bucket
// for the provided block height and channel point. This method will attempt to
// instantiate all buckets along the path if required.
func (ns *NurseryStore) createHeightChanBucket(tx kvdb.RwTx,
	height uint32, chanPoint *wire.OutPoint) (kvdb.RwBucket, error) {

	// Ensure that the height bucket for this nursery store exists.
	hghtBucket, err := ns.createHeightBucket(tx, height)
	if err != nil {
		return nil, err
	}

	// Serialize the provided channel point, as this generates the name of
	// the subdirectory corresponding to the channel of interest.
	var chanBuffer bytes.Buffer
	if err := graphdb.WriteOutpoint(&chanBuffer, chanPoint); err != nil {
		return nil, err
	}
	chanBytes := chanBuffer.Bytes()

	// Finally, create or retrieve an existing height-channel bucket for
	// this channel point.
	return hghtBucket.CreateBucketIfNotExists(chanBytes)
}

// getHeightChanBucketWrite retrieves an existing height-channel bucket from the
// nursery store, using the provided block height and channel point. if the
// bucket does not exist, or any bucket along its path does not exist, a nil
// value is returned.
func (ns *NurseryStore) getHeightChanBucketWrite(tx kvdb.RwTx,
	height uint32, chanPoint *wire.OutPoint) kvdb.RwBucket {

	// Retrieve the existing height bucket from this nursery store.
	hghtBucket := ns.getHeightBucketWrite(tx, height)
	if hghtBucket == nil {
		return nil
	}

	// Serialize the provided channel point, which generates the key for
	// looking up the proper height-channel bucket inside the height bucket.
	var chanBuffer bytes.Buffer
	if err := graphdb.WriteOutpoint(&chanBuffer, chanPoint); err != nil {
		return nil
	}
	chanBytes := chanBuffer.Bytes()

	// Finally, return the height bucket specified by the serialized channel
	// point.
	return hghtBucket.NestedReadWriteBucket(chanBytes)
}

// forEachHeightPrefix enumerates all outputs at the given height whose state
// prefix matches that which is provided. This is used as a subroutine to help
// enumerate crib and kindergarten outputs at a particular height. The callback
// is invoked with serialized bytes retrieved for each output of interest,
// allowing the caller to deserialize them into the appropriate type.
func (ns *NurseryStore) forEachHeightPrefix(tx kvdb.RTx, prefix []byte,
	height uint32, callback func([]byte) error) error {

	// Start by retrieving the height bucket corresponding to the provided
	// block height.
	chainBucket, hghtBucket := ns.getHeightBucketPath(tx, height)
	if hghtBucket == nil {
		return nil
	}

	// Using the height bucket as a starting point, we will traverse its
	// entire two-tier directory structure, and filter for outputs that have
	// the provided prefix. The first layer of the height bucket contains
	// buckets identified by a channel point, thus we first create list of
	// channels contained in this height bucket.
	var channelsAtHeight [][]byte
	if err := hghtBucket.ForEach(func(chanBytes, v []byte) error {
		if v == nil {
			channelsAtHeight = append(channelsAtHeight, chanBytes)
		}
		return nil
	}); err != nil {
		return err
	}

	// Additionally, grab the chain index, which we will facilitate queries
	// for each of the channel buckets of each of the channels in the list
	// we assembled above.
	chanIndex := chainBucket.NestedReadBucket(channelIndexKey)
	if chanIndex == nil {
		return errors.New("unable to retrieve channel index")
	}

	// Now, we are ready to enumerate all outputs with the desired prefix at
	// this block height. We do so by iterating over our list of channels at
	// this height, filtering for outputs in each height-channel bucket that
	// begin with the given prefix, and then retrieving the serialized
	// outputs from the appropriate channel bucket.
	for _, chanBytes := range channelsAtHeight {
		// Retrieve the height-channel bucket for this channel, which
		// holds a sub-bucket for all outputs maturing at this height.
		hghtChanBucket := hghtBucket.NestedReadBucket(chanBytes)
		if hghtChanBucket == nil {
			return fmt.Errorf("unable to retrieve height-channel "+
				"bucket at height %d for %x", height, chanBytes)
		}

		// Load the appropriate channel bucket from the channel index,
		// this will allow us to retrieve the individual serialized
		// outputs.
		chanBucket := chanIndex.NestedReadBucket(chanBytes)
		if chanBucket == nil {
			return fmt.Errorf("unable to retrieve channel "+
				"bucket: '%x'", chanBytes)
		}

		// Since all of the outputs of interest will start with the same
		// prefix, we will perform a prefix scan of the buckets
		// contained in the height-channel bucket, efficiently
		// enumerating the desired outputs.
		c := hghtChanBucket.ReadCursor()
		for k, _ := c.Seek(prefix); bytes.HasPrefix(
			k, prefix); k, _ = c.Next() {

			// Use the prefix output key emitted from our scan to
			// load the serialized babyOutput from the appropriate
			// channel bucket.
			outputBytes := chanBucket.Get(k)
			if outputBytes == nil {
				return errors.New("unable to retrieve output")
			}

			// Present the serialized bytes to our call back
			// function, which is responsible for deserializing the
			// bytes into the appropriate type.
			if err := callback(outputBytes); err != nil {
				return err
			}
		}
	}

	return nil
}

// forChanOutputs enumerates the outputs contained in a channel bucket to the
// provided callback. The callback accepts a key-value pair of byte slices
// corresponding to the prefixed-output key and the serialized output,
// respectively.
func (ns *NurseryStore) forChanOutputs(tx kvdb.RTx, chanPoint *wire.OutPoint,
	callback func([]byte, []byte) error) error {

	chanBucket := ns.getChannelBucket(tx, chanPoint)
	if chanBucket == nil {
		return ErrContractNotFound
	}

	return chanBucket.ForEach(callback)
}

// errBucketNotEmpty signals that an attempt to prune a particular
// bucket failed because it still has active outputs.
var errBucketNotEmpty = errors.New("bucket is not empty, cannot be pruned")

// removeOutputFromHeight will delete the given output from the specified
// height-channel bucket, and attempt to prune the upstream directories if they
// are empty.
func (ns *NurseryStore) removeOutputFromHeight(tx kvdb.RwTx, height uint32,
	chanPoint *wire.OutPoint, pfxKey []byte) error {

	// Retrieve the height-channel bucket and delete the prefixed output.
	hghtChanBucket := ns.getHeightChanBucketWrite(tx, height, chanPoint)
	if hghtChanBucket == nil {
		// Height-channel bucket already removed.
		return nil
	}

	// Try to delete the prefixed output from the target height-channel
	// bucket.
	if err := hghtChanBucket.Delete(pfxKey); err != nil {
		return err
	}

	// Retrieve the height bucket that contains the height-channel bucket.
	hghtBucket := ns.getHeightBucketWrite(tx, height)
	if hghtBucket == nil {
		return errors.New("height bucket not found")
	}

	var chanBuffer bytes.Buffer
	if err := graphdb.WriteOutpoint(&chanBuffer, chanPoint); err != nil {
		return err
	}

	// Try to remove the channel-height bucket if it this was the last
	// output in the bucket.
	err := removeBucketIfEmpty(hghtBucket, chanBuffer.Bytes())
	if err != nil && err != errBucketNotEmpty {
		return err
	} else if err == errBucketNotEmpty {
		return nil
	}

	// Attempt to prune the height bucket matching the kid output's
	// confirmation height in case that was the last height-chan bucket.
	pruned, err := ns.pruneHeight(tx, height)
	if err != nil && err != errBucketNotEmpty {
		return err
	} else if err == nil && pruned {
		utxnLog.Infof("Height bucket %d pruned", height)
	}

	return nil
}

// pruneHeight removes the height bucket at the provided height if and only if
// all active outputs at this height have been removed from their respective
// height-channel buckets. The returned boolean value indicated whether or not
// this invocation successfully pruned the height bucket.
func (ns *NurseryStore) pruneHeight(tx kvdb.RwTx, height uint32) (bool, error) {
	// Fetch the existing height index and height bucket.
	hghtIndex, hghtBucket := ns.getHeightBucketPathWrite(tx, height)
	if hghtBucket == nil {
		return false, nil
	}

	// Iterate over all channels stored at this block height. We will
	// attempt to remove each one if they are empty, keeping track of the
	// number of height-channel buckets that still have active outputs.
	if err := hghtBucket.ForEach(func(chanBytes, v []byte) error {
		// Skip the finalized txn key if it still exists from a previous
		// db version.
		if v != nil {
			return nil
		}

		// Attempt to each height-channel bucket from the height bucket
		// located above.
		hghtChanBucket := hghtBucket.NestedReadWriteBucket(chanBytes)
		if hghtChanBucket == nil {
			return errors.New("unable to find height-channel bucket")
		}

		return isBucketEmpty(hghtChanBucket)

	}); err != nil {
		return false, err
	}

	// Serialize the provided block height, such that it can be used as the
	// key to delete desired height bucket.
	var heightBytes [4]byte
	byteOrder.PutUint32(heightBytes[:], height)

	// All of the height-channel buckets are empty or have been previously
	// removed, proceed by removing the height bucket
	// altogether.
	if err := removeBucketIfExists(hghtIndex, heightBytes[:]); err != nil {
		return false, err
	}

	return true, nil
}

// removeBucketIfEmpty attempts to delete a bucket specified by name from the
// provided parent bucket.
func removeBucketIfEmpty(parent kvdb.RwBucket, bktName []byte) error {
	// Attempt to fetch the named bucket from its parent.
	bkt := parent.NestedReadWriteBucket(bktName)
	if bkt == nil {
		// No bucket was found, already removed?
		return nil
	}

	// The bucket exists, fail if it still has children.
	if err := isBucketEmpty(bkt); err != nil {
		return err
	}

	return parent.DeleteNestedBucket(bktName)
}

// removeBucketIfExists safely deletes the named bucket by first checking
// that it exists in the parent bucket.
func removeBucketIfExists(parent kvdb.RwBucket, bktName []byte) error {
	// Attempt to fetch the named bucket from its parent.
	bkt := parent.NestedReadWriteBucket(bktName)
	if bkt == nil {
		// No bucket was found, already removed?
		return nil
	}

	return parent.DeleteNestedBucket(bktName)
}

// isBucketEmpty returns errBucketNotEmpty if the bucket has a non-zero number
// of children.
func isBucketEmpty(parent kvdb.RBucket) error {
	return parent.ForEach(func(_, _ []byte) error {
		return errBucketNotEmpty
	})
}

// Compile-time constraint to ensure NurseryStore implements NurseryStorer.
var _ NurseryStorer = (*NurseryStore)(nil)
