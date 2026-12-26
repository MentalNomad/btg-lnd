package lnwallet

import (
	"testing"
	"time"

	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/wire"
	"github.com/btcsuite/btcwallet/wtxmgr"
	"github.com/lightningnetwork/lnd/channeldb"
	"github.com/lightningnetwork/lnd/input"
	"github.com/stretchr/testify/require"
)

// leaseOptionsController records optional output lease settings.
type leaseOptionsController struct {
	*mockWalletController

	leaseOpts LeaseOutputOptions
}

func TestVerifyFundingInputsRejectsMalformedWitnessScriptTable(t *testing.T) {
	activationHeight := uint32(1)
	wallet := &LightningWallet{Cfg: Config{NetParams: chaincfg.Params{
		BTGActivationHeight: &activationHeight,
	}}}

	t.Run("short table", func(t *testing.T) {
		tx := wire.NewMsgTx(2)
		outpoint := &wire.OutPoint{}
		tx.AddTxIn(wire.NewTxIn(outpoint, nil, nil))
		tx.AddTxIn(wire.NewTxIn(outpoint, nil, nil))
		err := wallet.verifyFundingInputs(tx, []*input.Script{{}})
		require.ErrorContains(t, err, "only 1 witness scripts were supplied")
	})

	t.Run("nil entry", func(t *testing.T) {
		tx := wire.NewMsgTx(2)
		outpoint := &wire.OutPoint{}
		tx.AddTxIn(wire.NewTxIn(outpoint, nil, nil))
		err := wallet.verifyFundingInputs(tx, []*input.Script{nil})
		require.ErrorContains(t, err, "missing witness script for funding input 0")
	})
}

// LeaseOutputWithOptions records the options passed through the wallet wrapper.
func (c *leaseOptionsController) LeaseOutputWithOptions(_ wtxmgr.LockID,
	_ wire.OutPoint, _ time.Duration,
	opts LeaseOutputOptions) (time.Time, error) {

	c.leaseOpts = opts

	return time.Unix(123, 0), nil
}

// TestResolveOutputLeaser verifies that optional lease capability detection
// reflects the concrete controller behind a LightningWallet wrapper.
func TestResolveOutputLeaser(t *testing.T) {
	t.Parallel()

	t.Run("supported", func(t *testing.T) {
		controller := &leaseOptionsController{
			mockWalletController: &mockWalletController{},
		}
		wallet := &LightningWallet{
			WalletController: controller,
		}

		leaser, ok := ResolveOutputLeaser(wallet)
		require.True(t, ok)
		require.Same(t, controller, leaser)
	})

	t.Run("unsupported", func(t *testing.T) {
		wallet := &LightningWallet{
			WalletController: &mockWalletController{},
		}

		leaser, ok := ResolveOutputLeaser(wallet)
		require.False(t, ok)
		require.Nil(t, leaser)
	})
}

// TestHandleFundingCounterPartySigsMissingReservation tests the missing
// reservation response.
func TestHandleFundingCounterPartySigsMissingReservation(t *testing.T) {
	t.Parallel()

	wallet := &LightningWallet{
		fundingLimbo: make(map[uint64]*ChannelReservation),
	}
	completeChan := make(chan *channeldb.OpenChannel, 1)
	errChan := make(chan error, 1)

	wallet.handleFundingCounterPartySigs(&addCounterPartySigsMsg{
		pendingFundingID: 1,
		completeChan:     completeChan,
		err:              errChan,
	})

	require.Len(t, completeChan, 1)
	require.Nil(t, <-completeChan)
	require.Len(t, errChan, 1)
	require.ErrorContains(t, <-errChan, "non-existent funding state")
}

// TestRegisterFundingIntent checks RegisterFundingIntent behaves as expected.
func TestRegisterFundingIntent(t *testing.T) {
	t.Parallel()

	require := require.New(t)

	// Create a testing wallet.
	lw, err := NewLightningWallet(Config{})
	require.NoError(err)

	// Init an empty testing channel ID.
	var testID [32]byte

	// Call the method with empty ID should give us an error.
	err = lw.RegisterFundingIntent(testID, nil)
	require.ErrorIs(err, ErrEmptyPendingChanID)

	// Modify the ID and call the method again should result in no error.
	testID[0] = 1
	err = lw.RegisterFundingIntent(testID, nil)
	require.NoError(err)

	// Call the method using the same ID should give us an error.
	err = lw.RegisterFundingIntent(testID, nil)
	require.ErrorIs(err, ErrDuplicatePendingChanID)
}
