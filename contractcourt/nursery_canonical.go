package contractcourt

import (
	"bytes"
	"crypto/sha256"
	"fmt"

	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/wire"
	"github.com/lightningnetwork/lnd/kvdb"
	"github.com/lightningnetwork/lnd/lnwallet"
	"github.com/lightningnetwork/lnd/sweep"
)

// canonicalNurseryOffer pairs one immutable offer marker with the exact
// kindergarten output whose serialized digest the marker commits to.
type canonicalNurseryOffer struct {
	marker   NurserySweepOffer
	kid      kidOutput
	kidBytes []byte
}

// loadCanonicalOffers takes a read-only snapshot before a linked journal
// write. The write transaction later compares both marker and kid bytes to
// this snapshot; a chain RPC is never made from inside that transaction.
func (ns *NurseryStore) loadCanonicalOffers(
	declared map[wire.OutPoint]sweep.NurseryAdmission) (
	map[wire.OutPoint]canonicalNurseryOffer, error) {

	var offers map[wire.OutPoint]canonicalNurseryOffer
	err := kvdb.View(ns.db, func(tx kvdb.RTx) error {
		offers = make(map[wire.OutPoint]canonicalNurseryOffer,
			len(declared))
		chainBucket := tx.ReadBucket(ns.pfxChainKey)
		if chainBucket == nil {
			return ErrSweepOfferUnresolved
		}
		markerBucket := chainBucket.NestedReadBucket(sweepOfferIndexKey)
		if markerBucket == nil {
			return ErrSweepOfferUnresolved
		}
		for outpoint, admission := range declared {
			key, err := sweepOfferOutpointKey(outpoint)
			if err != nil {
				return err
			}
			encoded := markerBucket.Get(key)
			if encoded == nil {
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
			kidKey, err := prefixOutputKey(kndrPrefix, outpoint)
			if err != nil {
				return err
			}
			chanBucket := ns.getChannelBucket(tx, &marker.ChanPoint)
			if chanBucket == nil {
				return ErrSweepOfferUnresolved
			}
			kidBytes := chanBucket.Get(kidKey)
			if kidBytes == nil ||
				sha256.Sum256(kidBytes) != marker.KidDigest {

				return ErrSweepOfferUnresolved
			}
			var kid kidOutput
			if err := kid.Decode(bytes.NewReader(kidBytes)); err != nil {
				return err
			}
			offers[outpoint] = canonicalNurseryOffer{
				marker: *marker, kid: kid,
				kidBytes: append([]byte(nil), kidBytes...),
			}
		}
		return nil
	}, func() { offers = nil })
	return offers, err
}

func canonicalOfferBatch(
	offers map[wire.OutPoint]canonicalNurseryOffer) []canonicalNurseryOffer {

	batch := make([]canonicalNurseryOffer, 0, len(offers))
	for _, offer := range offers {
		batch = append(batch, offer)
	}
	return batch
}

// validateCanonicalNurseryOffers checks current Core inclusion and maturity
// for a complete tagged batch under a stable tip. It does not lock Core's
// chainstate through a later send; callers must also retain the local offer
// and suspension gates, and repeat this check near each send.
func validateCanonicalNurseryOffers(chainIO lnwallet.BlockChainIO,
	genesis chainhash.Hash, offers []canonicalNurseryOffer) error {

	if chainIO == nil || len(offers) == 0 {
		return ErrSweepOfferUnresolved
	}
	bestHash, bestHeight, err := chainIO.GetBestBlock()
	if err != nil {
		return fmt.Errorf("nursery canonical tip: %w", err)
	}
	if bestHash == nil || *bestHash == (chainhash.Hash{}) ||
		bestHeight < 0 {

		return ErrSweepOfferUnresolved
	}
	initialBest := *bestHash
	actualGenesis, err := chainIO.GetBlockHash(0)
	if err != nil {
		return fmt.Errorf("nursery canonical genesis: %w", err)
	}
	if actualGenesis == nil || *actualGenesis != genesis {
		return ErrSweepOfferUnresolved
	}

	blocks := make(map[uint32]*wire.MsgBlock)
	for _, offer := range offers {
		marker := offer.marker
		kid := &offer.kid
		if marker.ConfHeight == 0 ||
			marker.ConfHeight > uint32(bestHeight) ||
			marker.ClassHeight == 0 ||
			marker.ClassHeight > uint32(bestHeight) ||
			marker.ConfBlock == (chainhash.Hash{}) ||
			kid.OutPoint() != marker.OutPoint ||
			kid.OriginChanPoint() == nil ||
			*kid.OriginChanPoint() != marker.ChanPoint ||
			kid.ConfHeight() != marker.ConfHeight {

			return ErrSweepOfferUnresolved
		}
		var intrinsicMaturity uint64
		if kid.BlocksToMaturity() == 0 {
			intrinsicMaturity = uint64(kid.absoluteMaturity)
		} else {
			intrinsicMaturity = uint64(kid.ConfHeight()) +
				uint64(kid.BlocksToMaturity())
		}
		if intrinsicMaturity > uint64(^uint32(0)) ||
			uint64(marker.ClassHeight) < intrinsicMaturity {

			return ErrSweepOfferUnresolved
		}
		var encoded bytes.Buffer
		if err := kid.Encode(&encoded); err != nil {
			return err
		}
		if sha256.Sum256(encoded.Bytes()) != marker.KidDigest {
			return ErrSweepOfferUnresolved
		}

		block, found := blocks[marker.ConfHeight]
		if !found {
			blockHash, err := chainIO.GetBlockHash(
				int64(marker.ConfHeight),
			)
			if err != nil {
				return fmt.Errorf("nursery canonical block %d: %w",
					marker.ConfHeight, err)
			}
			if blockHash == nil || *blockHash != marker.ConfBlock {
				return ErrSweepOfferUnresolved
			}
			canonicalHash := *blockHash
			block, err = chainIO.GetBlock(&canonicalHash)
			if err != nil {
				return fmt.Errorf("nursery canonical block body: %w",
					err)
			}
			if block == nil || block.BlockHash() != marker.ConfBlock {
				return ErrSweepOfferUnresolved
			}
			blocks[marker.ConfHeight] = block
		} else if block.BlockHash() != marker.ConfBlock {
			return ErrSweepOfferUnresolved
		}
		included, err := nurseryKidInBlock(kid, block)
		if err != nil {
			return err
		}
		if !included {
			return ErrSweepOfferUnresolved
		}
	}
	checkHash, checkHeight, err := chainIO.GetBestBlock()
	if err != nil {
		return fmt.Errorf("nursery canonical tip recheck: %w", err)
	}
	if checkHash == nil || *checkHash != initialBest ||
		checkHeight != bestHeight {

		return ErrSweepOfferUnresolved
	}
	return nil
}
