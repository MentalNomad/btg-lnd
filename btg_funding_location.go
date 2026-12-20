package lnd

import (
	"errors"
	"fmt"

	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/lightningnetwork/lnd/channeldb"
	"github.com/lightningnetwork/lnd/lnwallet"
)

// canonicalFundingLocation checks that an ordinary channel's persisted SCID
// still identifies its funding output on the backend's best chain. Spentness
// belongs to the chain arbitrator; a spend alone does not relocate the SCID.
// A false result means the channel cannot safely use that SCID. Backend errors
// are returned so startup stops instead of making a decision from weak data.
func canonicalFundingLocation(chain lnwallet.BlockChainIO,
	channel *channeldb.OpenChannel, expectedTip chainhash.Hash,
	expectedHeight int32) (bool, error) {

	scid := channel.ShortChanID()
	bestHash, bestHeight, err := chain.GetBestBlock()
	if err != nil {
		return false, fmt.Errorf("get best block: %w", err)
	}
	if bestHash == nil || *bestHash != expectedTip ||
		bestHeight != expectedHeight {

		return false, errors.New("backend tip changed before SCID check")
	}
	if bestHeight < 0 {
		return false, fmt.Errorf("negative best block height %d", bestHeight)
	}
	if uint64(scid.BlockHeight) > uint64(bestHeight) {
		return false, fmt.Errorf("funding SCID height %d exceeds backend tip %d",
			scid.BlockHeight, bestHeight)
	}

	blockHash, err := chain.GetBlockHash(int64(scid.BlockHeight))
	if err != nil {
		return false, fmt.Errorf("get funding block hash: %w", err)
	}
	if blockHash == nil {
		return false, errors.New("nil funding block hash")
	}
	block, err := chain.GetBlock(blockHash)
	if err != nil {
		return false, fmt.Errorf("get funding block: %w", err)
	}
	if block == nil {
		return false, errors.New("nil funding block")
	}
	if block.BlockHash() != *blockHash {
		return false, errors.New("funding block hash disagrees with backend")
	}

	// The canonical block may change while it is being fetched. Stop startup
	// and retry after the backend settles rather than borking from mixed tips.
	latestHash, err := chain.GetBlockHash(int64(scid.BlockHeight))
	if err != nil {
		return false, fmt.Errorf("recheck funding block hash: %w", err)
	}
	if latestHash == nil || *latestHash != *blockHash {
		return false, errors.New("funding block changed during SCID check")
	}

	canonical := false
	if int(scid.TxIndex) < len(block.Transactions) &&
		channel.FundingOutpoint.Index == uint32(scid.TxPosition) {

		fundingTx := block.Transactions[scid.TxIndex]
		if fundingTx != nil &&
			fundingTx.TxHash() == channel.FundingOutpoint.Hash &&
			int(channel.FundingOutpoint.Index) < len(fundingTx.TxOut) {

			fundingOutput := fundingTx.TxOut[channel.FundingOutpoint.Index]
			canonical = fundingOutput != nil &&
				fundingOutput.Value == int64(channel.Capacity)
		}
	}
	endHash, endHeight, err := chain.GetBestBlock()
	if err != nil {
		return false, fmt.Errorf("recheck best block: %w", err)
	}
	if endHash == nil || *endHash != expectedTip ||
		endHeight != expectedHeight {

		return false, errors.New("backend tip changed during SCID check")
	}
	return canonical, nil
}

// quarantineNonCanonicalFunding runs before channel services and peer
// admission. MarkBorked is durable and prevents an old-SCID link from being
// loaded on this or a later startup. A moved channel remains on disk for
// explicit force-close/recovery; it is never silently rekeyed or abandoned.
func (s *server) quarantineNonCanonicalFunding() error {
	channels, err := s.chanStateDB.FetchAllOpenChannels()
	if err != nil {
		return fmt.Errorf("fetch open channels for SCID check: %w", err)
	}
	if len(channels) == 0 {
		return nil
	}
	initialHash, initialHeight, err := s.cc.ChainIO.GetBestBlock()
	if err != nil {
		return fmt.Errorf("get initial best block for SCID check: %w", err)
	}
	if initialHash == nil {
		return errors.New("nil initial best block for SCID check")
	}
	initialTip := *initialHash
	var nonCanonical []*channeldb.OpenChannel
	for _, channel := range channels {
		if channel == nil {
			return errors.New("nil open channel in SCID check")
		}
		if channel.IsPending || channel.IsZeroConf() ||
			channel.IsOffchainDisabled() {

			continue
		}
		canonical, err := canonicalFundingLocation(
			s.cc.ChainIO, channel, initialTip, initialHeight,
		)
		if err != nil {
			return fmt.Errorf("check funding location for %v: %w",
				channel.FundingOutpoint, err)
		}
		if canonical {
			continue
		}
		nonCanonical = append(nonCanonical, channel)
	}
	finalHash, finalHeight, err := s.cc.ChainIO.GetBestBlock()
	if err != nil {
		return fmt.Errorf("get final best block for SCID check: %w", err)
	}
	if finalHash == nil {
		return errors.New("nil final best block for SCID check")
	}
	if *finalHash != initialTip || finalHeight != initialHeight {
		return errors.New("backend tip changed during SCID check")
	}
	for _, channel := range nonCanonical {
		canonical, err := canonicalFundingLocation(
			s.cc.ChainIO, channel, initialTip, initialHeight,
		)
		if err != nil {
			return fmt.Errorf("recheck funding location for %v: %w",
				channel.FundingOutpoint, err)
		}
		if canonical {
			return fmt.Errorf("funding location for %v changed "+
				"during startup scan", channel.FundingOutpoint)
		}
	}
	finalHash, finalHeight, err = s.cc.ChainIO.GetBestBlock()
	if err != nil {
		return fmt.Errorf("get pre-quarantine best block: %w", err)
	}
	if finalHash == nil || *finalHash != initialTip ||
		finalHeight != initialHeight {

		return errors.New("backend tip changed before SCID quarantine")
	}
	for _, channel := range nonCanonical {
		if err := channel.MarkBorked(); err != nil {
			return fmt.Errorf("quarantine stale SCID for %v: %w",
				channel.FundingOutpoint, err)
		}
		srvrLog.Warnf("Quarantined channel %v with non-canonical "+
			"funding SCID %v; no automatic rekey or close was made",
			channel.FundingOutpoint, channel.ShortChanID())
	}
	return nil
}

// checkBTGFundingBeforeAdd keeps an already running ordinary channel from
// admitting another HTLC after its funding transaction moves to a different
// block or transaction position. The check uses a single captured best tip;
// uncertainty rejects the add without durably borking a channel. A stable
// mismatch suspends the funding outpoint in memory before the link is failed
// by its caller. Absence from one replacement block is not proof of durable
// relocation: the funding transaction may still be in the mempool.
//
// A production add holds an admission permit from this check through its
// channel-state mutation. This does not make the backend chain atomic with
// the check: Core can change before its notifier callback reaches this gate,
// and already queued or signed updates need separate resolution.
func (s *server) checkBTGFundingBeforeAdd(
	channel *channeldb.OpenChannel) error {

	if channel == nil {
		return errors.New("nil channel in BTG funding admission check")
	}
	if channel.IsOffchainDisabled() {
		return fmt.Errorf("channel %v is offchain disabled",
			channel.FundingOutpoint)
	}
	if channel.IsPending || channel.IsZeroConf() {
		return nil
	}
	if s.btgFundingReorg != nil {
		if err := s.btgFundingReorg.blocked(channel); err != nil {
			return err
		}
	}

	tip, height, err := s.cc.ChainIO.GetBestBlock()
	if err != nil {
		return fmt.Errorf("get best block for funding admission: %w", err)
	}
	if tip == nil {
		return errors.New("nil best block for funding admission")
	}
	canonical, err := canonicalFundingLocation(
		s.cc.ChainIO, channel, *tip, height,
	)
	if err != nil {
		return fmt.Errorf("check funding admission for %v: %w",
			channel.FundingOutpoint, err)
	}
	if canonical {
		if s.btgFundingReorg != nil {
			return s.btgFundingReorg.blocked(channel)
		}
		return nil
	}
	// A disconnect can briefly expose an orphan replacement before the
	// original funding branch wins again. Recheck the same captured tip;
	// uncertainty rejects this add without a persistent status transition.
	canonical, err = canonicalFundingLocation(
		s.cc.ChainIO, channel, *tip, height,
	)
	if err != nil {
		return fmt.Errorf("recheck funding admission for %v: %w",
			channel.FundingOutpoint, err)
	}
	if canonical {
		return fmt.Errorf("funding location for %v changed during "+
			"live admission check", channel.FundingOutpoint)
	}
	if s.btgFundingReorg != nil {
		if err := s.btgFundingReorg.blocked(channel); err != nil {
			return err
		}
	}
	if s.btgFundingReorg != nil {
		s.btgFundingReorg.suspendPoint(
			channel.FundingOutpoint, channel.ShortChanID().BlockHeight,
		)
	}
	srvrLog.Warnf("Suspended live channel %v after funding SCID %v "+
		"became non-canonical; durable relocation remains unverified",
		channel.FundingOutpoint,
		channel.ShortChanID())
	return fmt.Errorf("funding location for channel %v is not canonical at SCID %v",
		channel.FundingOutpoint, channel.ShortChanID())
}

// checkBTGFundingBeforePeer serializes the peer's funding check with notifier
// latch updates. Link creation follows this check and may race a later latch;
// each HTLC add has its own admission permit. The raw funding check is also
// used by beginBTGFundingAdd while that permit is already held.
func (s *server) checkBTGFundingBeforePeer(
	channel *channeldb.OpenChannel) error {

	if s.btgFundingReorg == nil {
		return s.checkBTGFundingBeforeAdd(channel)
	}
	s.btgFundingReorg.admission.Lock()
	defer s.btgFundingReorg.admission.Unlock()
	return s.checkBTGFundingBeforeAdd(channel)
}

func (s *server) beginBTGFundingAdd(
	channel *channeldb.OpenChannel) (func(), error) {

	if s.btgFundingReorg == nil {
		if err := s.checkBTGFundingBeforeAdd(channel); err != nil {
			return nil, err
		}
		return func() {}, nil
	}
	return s.btgFundingReorg.beginAdd(func() error {
		return s.checkBTGFundingBeforeAdd(channel)
	})
}
