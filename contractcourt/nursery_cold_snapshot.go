package contractcourt

import (
	"bytes"
	"crypto/sha256"
	"fmt"

	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/wire"
	graphdb "github.com/lightningnetwork/lnd/graph/db"
	"github.com/lightningnetwork/lnd/kvdb"
	"github.com/lightningnetwork/lnd/sweep"
)

// These limits bound a conservative estimate of decoded data as well as the
// number of records retained in memory. Exceeding either fails closed.
const (
	coldNurserySnapshotLimit      = 128 << 20
	coldNurserySnapshotMaxRecords = 10_000
	coldNurseryRecordOverhead     = 4 << 10
)

// ColdPublishIntent keeps every signed attempt, including old RBF variants.
// UnknownProvenance identifies a version-one journal whose empty admission
// list cannot establish that its inputs are unrelated to nursery markers.
type ColdPublishIntent struct {
	TxID              chainhash.Hash
	Record            sweep.PublishIntentRecord
	UnknownProvenance bool
}

// ColdOfferPrevout is the amount and script recorded in a marker's exact
// kindergarten kid. KidAmount and DescriptorOutput are retained separately
// so a discrepancy cannot be hidden by choosing one copy. The script is a
// detached copy. This is database evidence, not a Core UTXO or send permit.
type ColdOfferPrevout struct {
	OutPoint         wire.OutPoint
	KidAmount        int64
	DescriptorOutput wire.TxOut
}

// ColdNurseryPublicationSnapshot is detached read-only evidence from one
// channel DB view. It contains signed witnesses and admission tokens: callers
// must keep it private. It grants no offer, publication or rebroadcast authority.
type ColdNurseryPublicationSnapshot struct {
	Offers   []NurserySweepOffer
	Prevouts []ColdOfferPrevout
	Intents  []ColdPublishIntent
}

// SnapshotColdPublication validates the chain-scoped marker index and the
// global signed-intent journal in one channel DB read transaction. An orphan,
// mismatched, or incomplete version-two link fails closed. It cannot inspect
// the separate wallet DB or Core and does not replace CheckNoSweepOffers.
func (ns *NurseryStore) SnapshotColdPublication() (
	*ColdNurseryPublicationSnapshot, error) {

	var snapshot *ColdNurseryPublicationSnapshot
	err := kvdb.View(ns.db, func(tx kvdb.RTx) error {
		snapshot = &ColdNurseryPublicationSnapshot{}
		markers := make(map[wire.OutPoint]NurserySweepOffer)
		var retained uint64
		var records int
		account := func(raw int) error {
			if raw < 0 || records >= coldNurserySnapshotMaxRecords ||
				retained > coldNurserySnapshotLimit ||
				coldNurseryRecordOverhead >
					coldNurserySnapshotLimit-retained {

				return ErrSweepOfferUnresolved
			}
			remaining := coldNurserySnapshotLimit - retained -
				coldNurseryRecordOverhead
			if uint64(raw) > remaining/8 {
				return ErrSweepOfferUnresolved
			}
			retained += coldNurseryRecordOverhead + 8*uint64(raw)
			records++
			return nil
		}
		chainBucket := tx.ReadBucket(ns.pfxChainKey)
		if chainBucket != nil {
			markerBucket := chainBucket.NestedReadBucket(
				sweepOfferIndexKey,
			)
			if markerBucket == nil {
				if err := chainBucket.ForEach(func(key, _ []byte) error {
					if bytes.Equal(key, sweepOfferIndexKey) {
						return ErrSweepOfferUnresolved
					}
					return nil
				}); err != nil {
					return err
				}
			} else {
				err := markerBucket.ForEach(func(key, value []byte) error {
					if len(key) != 36 || value == nil {
						return ErrSweepOfferUnresolved
					}
					var outpoint wire.OutPoint
					if err := graphdb.ReadOutpoint(
						bytes.NewReader(key), &outpoint,
					); err != nil {
						return err
					}
					marker, err := decodeSweepOffer(outpoint, value)
					if err != nil {
						return err
					}
					prevout, err := ns.coldOfferPrevout(
						tx, marker, len(key)+len(value), account,
					)
					if err != nil {
						return err
					}
					markers[outpoint] = *marker
					snapshot.Offers = append(snapshot.Offers, *marker)
					snapshot.Prevouts = append(snapshot.Prevouts, prevout)
					return nil
				})
				if err != nil {
					return err
				}
			}
		}
		// A marker's expected class leaf alone cannot rule out another
		// preschool, crib, kindergarten, or graduated copy of its outpoint.
		// Scan both complete indexes in this same read view.
		if len(markers) != 0 {
			relations := make(map[wire.OutPoint]*sweepInputRelation,
				len(markers))
			for outpoint, marker := range markers {
				current := marker
				relations[outpoint] = &sweepInputRelation{
					marker: &current,
				}
			}
			if err := ns.scanSweepInputIndexesBatch(
				tx, relations,
			); err != nil {
				return err
			}
		}
		return sweep.VisitPublishIntentRecordsInTx(tx,
			func(txid chainhash.Hash,
				record *sweep.PublishIntentRecord,
				encodedSize int) error {

				if err := account(chainhash.HashSize +
					encodedSize); err != nil {

					return err
				}
				if len(record.NurseryAdmissions) != 0 {
					linked := make(map[wire.OutPoint]struct{},
						len(record.NurseryAdmissions))
					for _, admission := range record.NurseryAdmissions {
						marker, found := markers[admission.OutPoint]
						if !found ||
							marker.Generation != admission.Generation ||
							marker.AdmissionToken != admission.Token {

							return fmt.Errorf("%w: linked intent %v",
								ErrSweepOfferUnresolved, txid)
						}
						linked[admission.OutPoint] = struct{}{}
					}
					for _, in := range record.Tx.TxIn {
						if _, marked := markers[in.PreviousOutPoint]; !marked {

							continue
						}
						if _, found := linked[in.PreviousOutPoint]; !found {

							return fmt.Errorf("%w: unlinked input %v",
								ErrSweepOfferUnresolved, txid)
						}
					}
				}
				snapshot.Intents = append(snapshot.Intents,
					ColdPublishIntent{
						TxID: txid, Record: *record,
						UnknownProvenance: len(
							record.NurseryAdmissions,
						) == 0,
					})
				return nil
			})
	}, func() { snapshot = nil })
	if err != nil {
		return nil, err
	}
	return snapshot, nil
}

// coldOfferPrevout verifies the marker's referenced kid and primary class
// index in the same read view. The caller scans for conflicting copies in
// both complete indexes before returning a snapshot.
func (ns *NurseryStore) coldOfferPrevout(tx kvdb.RTx,
	marker *NurserySweepOffer, markerSize int,
	account func(int) error) (ColdOfferPrevout, error) {

	var empty ColdOfferPrevout
	key, err := prefixOutputKey(kndrPrefix, marker.OutPoint)
	if err != nil {
		return empty, err
	}
	chanBucket := ns.getChannelBucket(tx, &marker.ChanPoint)
	if chanBucket == nil {
		return empty, ErrSweepOfferUnresolved
	}
	encodedKid := chanBucket.Get(key)
	if encodedKid == nil {
		return empty, ErrSweepOfferUnresolved
	}
	if err := account(markerSize + len(encodedKid)); err != nil {
		return empty, err
	}
	if sha256.Sum256(encodedKid) != marker.KidDigest {
		return empty, ErrSweepOfferUnresolved
	}
	var kid kidOutput
	if err := kid.Decode(bytes.NewReader(encodedKid)); err != nil {
		return empty, ErrSweepOfferUnresolved
	}
	if kid.OutPoint() != marker.OutPoint ||
		*kid.OriginChanPoint() != marker.ChanPoint ||
		kid.ConfHeight() != marker.ConfHeight ||
		kid.Amount() <= 0 || kid.signDesc.Output == nil ||
		kid.signDesc.Output.Value <= 0 ||
		len(kid.signDesc.Output.PkScript) == 0 {
		return empty, ErrSweepOfferUnresolved
	}
	heightBucket := ns.getHeightBucket(tx, marker.ClassHeight)
	if heightBucket == nil {
		return empty, ErrSweepOfferUnresolved
	}
	var chanKey bytes.Buffer
	if err := graphdb.WriteOutpoint(&chanKey, &marker.ChanPoint); err != nil {
		return empty, err
	}
	heightChan := heightBucket.NestedReadBucket(chanKey.Bytes())
	if heightChan == nil {
		return empty, ErrSweepOfferUnresolved
	}
	leaf := heightChan.Get(key)
	if leaf == nil || len(leaf) != 0 {
		return empty, ErrSweepOfferUnresolved
	}
	return ColdOfferPrevout{
		OutPoint:  marker.OutPoint,
		KidAmount: int64(kid.Amount()),
		DescriptorOutput: wire.TxOut{
			Value:    kid.signDesc.Output.Value,
			PkScript: bytes.Clone(kid.signDesc.Output.PkScript),
		},
	}, nil
}
