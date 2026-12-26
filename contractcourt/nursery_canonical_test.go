package contractcourt

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/wire"
	"github.com/lightningnetwork/lnd/channeldb"
	"github.com/lightningnetwork/lnd/fn/v2"
	"github.com/lightningnetwork/lnd/input"
	"github.com/lightningnetwork/lnd/lntest/mock"
	"github.com/lightningnetwork/lnd/sweep"
	"github.com/stretchr/testify/require"
)

type nurseryCanonicalChain struct {
	mock.ChainIO
	genesis         chainhash.Hash
	tip             chainhash.Hash
	tipHeight       int32
	block           *wire.MsgBlock
	bestReads       int
	changeTip       bool
	changeAfter     int
	mutateSharedTip bool
	blockReadErr    error
}

func canonicalStoreFixture(t *testing.T) (*channeldb.DB,
	*NurseryStore, *nurseryCanonicalChain, sweep.NurseryAdmission,
	*wire.MsgTx) {

	t.Helper()
	chain, offer := canonicalOfferFixture(t)
	db := channeldb.OpenForTesting(t, t.TempDir())
	store, err := NewNurseryStore(&chain.genesis, db)
	require.NoError(t, err)
	kid := offer.kid
	kid.SetConfHeight(0)
	require.NoError(t, store.Incubate([]kidOutput{kid}, nil))
	kid.SetConfHeight(2125)
	require.NoError(t, store.PreschoolToKinder(&kid, 0))
	marker, err := store.CreateSweepOffer(&kid, offer.marker.ConfBlock)
	require.NoError(t, err)
	require.Equal(t, offer.marker.ClassHeight, marker.ClassHeight)
	admission := sweep.NurseryAdmission{
		OutPoint: marker.OutPoint, Generation: marker.Generation,
		Token: marker.AdmissionToken,
	}
	require.NoError(t, store.AcknowledgeSweeperAdmission(admission))
	tx := outboundTestTx(kid.OutPoint())
	return db, store, chain, admission, tx
}

func TestCanonicalNurseryPublicationGates(t *testing.T) {
	t.Run("bound canonical send", func(t *testing.T) {
		_, store, chain, admission, tx := canonicalStoreFixture(t)
		require.NoError(t, store.SetCanonicalChainIO(chain))
		require.ErrorIs(t, store.SetCanonicalChainIO(chain),
			ErrSweepOfferUnresolved)
		require.NoError(t, store.WithMarkerLinkedPublishIntent(
			tx, []sweep.NurseryAdmission{admission},
			func(signed *wire.MsgTx) error {
				release, err := store.BeginOutbound(
					[]*wire.MsgTx{signed},
				)
				if err != nil {
					return err
				}
				release()
				return nil
			},
		))
		require.Equal(t, 6, chain.bestReads)
	})
	t.Run("unbound fails before journal", func(t *testing.T) {
		db, store, _, admission, tx := canonicalStoreFixture(t)
		require.ErrorIs(t, store.WithMarkerLinkedPublishIntent(
			tx, []sweep.NurseryAdmission{admission},
			func(*wire.MsgTx) error { return nil },
		), ErrSweepOfferUnresolved)
		_, err := sweep.FetchPublishIntentRecord(db, tx.TxHash())
		require.ErrorIs(t, err, sweep.ErrPublishIntentNotFound)
	})
	t.Run("stale before journal", func(t *testing.T) {
		db, store, chain, admission, tx := canonicalStoreFixture(t)
		require.NoError(t, store.SetCanonicalChainIO(chain))
		chain.tipHeight--
		require.ErrorIs(t, store.WithMarkerLinkedPublishIntent(
			tx, []sweep.NurseryAdmission{admission},
			func(*wire.MsgTx) error { return nil },
		), ErrSweepOfferUnresolved)
		_, err := sweep.FetchPublishIntentRecord(db, tx.TxHash())
		require.ErrorIs(t, err, sweep.ErrPublishIntentNotFound)
	})
	t.Run("stale before lower send retains journal", func(t *testing.T) {
		db, store, chain, admission, tx := canonicalStoreFixture(t)
		require.NoError(t, store.SetCanonicalChainIO(chain))
		err := store.WithMarkerLinkedPublishIntent(
			tx, []sweep.NurseryAdmission{admission},
			func(signed *wire.MsgTx) error {
				chain.tipHeight--
				_, err := store.BeginOutbound(
					[]*wire.MsgTx{signed},
				)
				return err
			},
		)
		require.ErrorIs(t, err, ErrSweepOfferUnresolved)
		_, err = sweep.FetchPublishIntentRecord(db, tx.TxHash())
		require.NoError(t, err)
	})
	t.Run("stale after journal skips callback", func(t *testing.T) {
		db, store, chain, admission, tx := canonicalStoreFixture(t)
		require.NoError(t, store.SetCanonicalChainIO(chain))
		chain.changeAfter = 2
		called := false
		err := store.WithMarkerLinkedPublishIntent(
			tx, []sweep.NurseryAdmission{admission},
			func(*wire.MsgTx) error {
				called = true
				return nil
			},
		)
		require.ErrorIs(t, err, ErrSweepOfferUnresolved)
		require.False(t, called)
		_, err = sweep.FetchPublishIntentRecord(db, tx.TxHash())
		require.NoError(t, err)
	})
}

func (c *nurseryCanonicalChain) GetBestBlock() (*chainhash.Hash,
	int32, error) {

	c.bestReads++
	if c.changeAfter != 0 && c.bestReads > c.changeAfter {
		return &c.tip, c.tipHeight - 1, nil
	}
	if c.mutateSharedTip && c.bestReads > 1 {
		c.tip[0]++
	}
	if c.changeTip && c.bestReads > 1 {
		changed := c.tip
		changed[0]++
		return &changed, c.tipHeight, nil
	}
	return &c.tip, c.tipHeight, nil
}

func (c *nurseryCanonicalChain) GetBlockHash(
	height int64) (*chainhash.Hash, error) {

	if height == 0 {
		return &c.genesis, nil
	}
	if height != 2125 || c.block == nil {
		return nil, errors.New("block unavailable")
	}
	hash := c.block.BlockHash()
	return &hash, nil
}

func (c *nurseryCanonicalChain) GetBlock(
	hash *chainhash.Hash) (*wire.MsgBlock, error) {

	if c.blockReadErr != nil {
		return nil, c.blockReadErr
	}
	if c.block == nil || hash == nil || c.block.BlockHash() != *hash {
		return nil, errors.New("block unavailable")
	}
	return c.block, nil
}

func canonicalOfferFixture(t *testing.T) (*nurseryCanonicalChain,
	canonicalNurseryOffer) {

	t.Helper()
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
		Hash: chainhash.Hash{8}, Index: 0,
	}})
	tx.AddTxOut(signDescriptors[0].Output)
	outpoint := wire.OutPoint{Hash: tx.TxHash(), Index: 0}
	chanPoint := outPoints[0]
	kid := makeKidOutput(
		&outpoint, &chanPoint, 144,
		input.HtlcAcceptedSuccessSecondLevel,
		&signDescriptors[0], 0, fn.None[int32](),
	)
	kid.SetConfHeight(2125)
	var encoded bytes.Buffer
	require.NoError(t, kid.Encode(&encoded))
	block := &wire.MsgBlock{
		Header:       wire.BlockHeader{Nonce: 2125},
		Transactions: []*wire.MsgTx{tx},
	}
	chain := &nurseryCanonicalChain{
		genesis:   chainhash.Hash{1},
		tip:       chainhash.Hash{2},
		tipHeight: 2269,
		block:     block,
	}
	return chain, canonicalNurseryOffer{
		marker: NurserySweepOffer{
			OutPoint: outpoint, ChanPoint: chanPoint,
			ConfHeight: 2125, ConfBlock: block.BlockHash(),
			ClassHeight: 2269,
			KidDigest:   sha256.Sum256(encoded.Bytes()),
		},
		kid: kid,
	}
}

func TestValidateCanonicalNurseryOffers(t *testing.T) {
	t.Run("canonical and late class", func(t *testing.T) {
		chain, offer := canonicalOfferFixture(t)
		require.NoError(t, validateCanonicalNurseryOffers(
			chain, chain.genesis, []canonicalNurseryOffer{offer},
		))
		require.Equal(t, 2, chain.bestReads)
		chain.tipHeight = 2270
		offer.marker.ClassHeight = 2270
		require.NoError(t, validateCanonicalNurseryOffers(
			chain, chain.genesis, []canonicalNurseryOffer{offer},
		))
		offer.kid.blocksToMaturity = 0
		offer.kid.absoluteMaturity = 2200
		var encoded bytes.Buffer
		require.NoError(t, offer.kid.Encode(&encoded))
		offer.marker.KidDigest = sha256.Sum256(encoded.Bytes())
		require.NoError(t, validateCanonicalNurseryOffers(
			chain, chain.genesis, []canonicalNurseryOffer{offer},
		))
		offer.kid.absoluteMaturity = 2000
		offer.marker.ClassHeight = 2000
		encoded.Reset()
		require.NoError(t, offer.kid.Encode(&encoded))
		offer.marker.KidDigest = sha256.Sum256(encoded.Bytes())
		require.NoError(t, validateCanonicalNurseryOffers(
			chain, chain.genesis, []canonicalNurseryOffer{offer},
		))
	})
	t.Run("exact output mismatch", func(t *testing.T) {
		chain, offer := canonicalOfferFixture(t)
		offer.kid.signDesc.Output = &wire.TxOut{
			Value: 1, PkScript: []byte{0x51},
		}
		var encoded bytes.Buffer
		require.NoError(t, offer.kid.Encode(&encoded))
		offer.marker.KidDigest = sha256.Sum256(encoded.Bytes())
		require.Error(t, validateCanonicalNurseryOffers(
			chain, chain.genesis, []canonicalNurseryOffer{offer},
		))
	})
	t.Run("two inputs one stable tip", func(t *testing.T) {
		chain, first := canonicalOfferFixture(t)
		tx := wire.NewMsgTx(3)
		tx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{
			Hash: chainhash.Hash{7}, Index: 0,
		}})
		tx.AddTxOut(signDescriptors[0].Output)
		chain.block.Transactions = append(chain.block.Transactions, tx)
		outpoint := wire.OutPoint{Hash: tx.TxHash(), Index: 0}
		chanPoint := outPoints[2]
		kid := makeKidOutput(
			&outpoint, &chanPoint, 144,
			input.HtlcAcceptedSuccessSecondLevel,
			&signDescriptors[0], 0, fn.None[int32](),
		)
		kid.SetConfHeight(2125)
		var encoded bytes.Buffer
		require.NoError(t, kid.Encode(&encoded))
		second := canonicalNurseryOffer{
			marker: NurserySweepOffer{
				OutPoint: outpoint, ChanPoint: chanPoint,
				ConfHeight:  2125,
				ConfBlock:   chain.block.BlockHash(),
				ClassHeight: 2269,
				KidDigest:   sha256.Sum256(encoded.Bytes()),
			},
			kid: kid,
		}
		require.NoError(t, validateCanonicalNurseryOffers(
			chain, chain.genesis,
			[]canonicalNurseryOffer{first, second},
		))
		require.Equal(t, 2, chain.bestReads)
	})
	for _, test := range []struct {
		name   string
		change func(*nurseryCanonicalChain, *canonicalNurseryOffer)
	}{
		{"different confirmation block", func(_ *nurseryCanonicalChain,
			o *canonicalNurseryOffer) {
			o.marker.ConfBlock = chainhash.Hash{9}
		}},
		{"missing transaction", func(c *nurseryCanonicalChain,
			_ *canonicalNurseryOffer) {
			c.block.Transactions = nil
		}},
		{"altered source transaction", func(c *nurseryCanonicalChain,
			_ *canonicalNurseryOffer) {
			c.block.Transactions[0].TxOut[0] = &wire.TxOut{
				Value: 1, PkScript: []byte{0x51},
			}
		}},
		{"immature tip", func(c *nurseryCanonicalChain,
			_ *canonicalNurseryOffer) {
			c.tipHeight = 2268
		}},
		{"class before maturity", func(_ *nurseryCanonicalChain,
			o *canonicalNurseryOffer) {
			o.marker.ClassHeight = 2268
		}},
		{"wrong kid digest", func(_ *nurseryCanonicalChain,
			o *canonicalNurseryOffer) {
			o.marker.KidDigest = [sha256.Size]byte{1}
		}},
		{"changed tip", func(c *nurseryCanonicalChain,
			_ *canonicalNurseryOffer) {
			c.changeTip = true
		}},
		{"mutated shared tip pointer", func(c *nurseryCanonicalChain,
			_ *canonicalNurseryOffer) {
			c.mutateSharedTip = true
		}},
		{"wrong genesis", func(c *nurseryCanonicalChain,
			_ *canonicalNurseryOffer) {
			c.genesis = chainhash.Hash{9}
		}},
		{"backend error", func(c *nurseryCanonicalChain,
			_ *canonicalNurseryOffer) {
			c.blockReadErr = errors.New("block read failed")
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			chain, offer := canonicalOfferFixture(t)
			expectedGenesis := chain.genesis
			test.change(chain, &offer)
			require.Error(t, validateCanonicalNurseryOffers(
				chain, expectedGenesis,
				[]canonicalNurseryOffer{offer},
			))
		})
	}
}
