package contractcourt

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
	"github.com/btcsuite/btcwallet/walletdb"
	"github.com/btcsuite/btcwallet/wtxmgr"
	"github.com/lightningnetwork/lnd/channeldb"
	"github.com/lightningnetwork/lnd/fn/v2"
	"github.com/lightningnetwork/lnd/input"
	"github.com/lightningnetwork/lnd/kvdb"
	"github.com/lightningnetwork/lnd/sweep"
	"github.com/stretchr/testify/require"
)

type coldNativeFixtureInput struct {
	ParentTxID   string `json:"parent_txid"`
	SweepTxID    string `json:"sweep_txid"`
	ParentVout   uint32 `json:"parent_vout"`
	ParentValue  int64  `json:"parent_value"`
	ParentScript string `json:"parent_script"`
	ParentHeight uint32 `json:"parent_height"`
	ParentBlock  string `json:"parent_block"`
	SweepHeight  uint32 `json:"sweep_height"`
	SweepBlock   string `json:"sweep_block"`
}

// TestGenerateColdNativeSweepFixture is an explicitly opted-in, one-use
// fixture builder. Its marker is constructed after the fact from an already
// confirmed synthetic native sweep. This is a cold-inspection input, never
// evidence that the live nursery handoff created this marker.
func TestGenerateColdNativeSweepFixture(t *testing.T) {
	root := os.Getenv("BTG_COLD_NATIVE_FIXTURE_ROOT")
	if root == "" {
		t.Skip("one-use fixture builder is opt-in")
	}
	info, err := os.Lstat(root)
	require.NoError(t, err)
	require.True(t, info.IsDir())
	require.Equal(t, os.FileMode(0700), info.Mode().Perm())

	metadataBytes, err := os.ReadFile(filepath.Join(root, "inputs.json"))
	require.NoError(t, err)
	var inputData coldNativeFixtureInput
	require.NoError(t, json.Unmarshal(metadataBytes, &inputData))
	require.Equal(t, "8b4e05a0b167a9fb076bae1adae9a8c2b9231921c6871979791f1bfe04694cf9", inputData.ParentTxID)
	require.Equal(t, "426f113c9f1c6e3b9f7caabb8a7a7d6ee1792ef365653624041ad7cbaee0922f", inputData.SweepTxID)
	require.Equal(t, uint32(2019), inputData.ParentHeight)
	require.Equal(t, uint32(2023), inputData.SweepHeight)
	parentBytes, err := os.ReadFile(filepath.Join(root, "parent.tx"))
	require.NoError(t, err)
	sweepBytes, err := os.ReadFile(filepath.Join(root, "sweep.tx"))
	require.NoError(t, err)
	var parent, signedSweep wire.MsgTx
	parentReader := bytes.NewReader(parentBytes)
	require.NoError(t, parent.Deserialize(parentReader))
	require.Zero(t, parentReader.Len())
	var roundTrip bytes.Buffer
	require.NoError(t, parent.Serialize(&roundTrip))
	require.Equal(t, parentBytes, roundTrip.Bytes())
	sweepReader := bytes.NewReader(sweepBytes)
	require.NoError(t, signedSweep.Deserialize(sweepReader))
	require.Zero(t, sweepReader.Len())
	roundTrip.Reset()
	require.NoError(t, signedSweep.Serialize(&roundTrip))
	require.Equal(t, sweepBytes, roundTrip.Bytes())
	require.Equal(t, inputData.ParentTxID, parent.TxHash().String())
	require.Equal(t, inputData.SweepTxID, signedSweep.TxHash().String())
	require.Len(t, signedSweep.TxIn, 1)
	require.Less(t, int(inputData.ParentVout), len(parent.TxOut))
	previous := wire.OutPoint{Hash: parent.TxHash(), Index: inputData.ParentVout}
	require.Equal(t, previous, signedSweep.TxIn[0].PreviousOutPoint)
	parentOutput := parent.TxOut[inputData.ParentVout]
	parentScript, err := hex.DecodeString(inputData.ParentScript)
	require.NoError(t, err)
	require.Equal(t, inputData.ParentValue, parentOutput.Value)
	require.Equal(t, parentScript, parentOutput.PkScript)
	require.Len(t, signedSweep.TxIn[0].Witness, 3)
	witnessScript := signedSweep.TxIn[0].Witness[2]
	require.Len(t, witnessScript, 75)
	require.Equal(t, byte(txscript.OP_4), witnessScript[36])
	key, err := btcec.ParsePubKey(witnessScript[40:73])
	require.NoError(t, err)
	blockHash, err := chainhash.NewHashFromStr(inputData.ParentBlock)
	require.NoError(t, err)
	require.NotEqual(t, chainhash.Hash{}, *blockHash)

	channelDir := filepath.Join(root, "channel")
	walletDir := filepath.Join(root, "wallet")
	require.NoError(t, os.Mkdir(channelDir, 0700))
	require.NoError(t, os.Mkdir(walletDir, 0700))
	backend, err := kvdb.GetBoltBackend(&kvdb.BoltBackendConfig{
		DBPath: channelDir, DBFileName: "channel.db",
		NoFreelistSync: true, DBTimeout: kvdb.DefaultDBTimeout,
	})
	require.NoError(t, err)
	channelDB, err := channeldb.CreateWithBackend(backend)
	require.NoError(t, err)
	chainHash := *chaincfg.BTGRegressionNetParams.GenesisHash
	store, err := NewNurseryStore(&chainHash, channelDB)
	require.NoError(t, err)
	fundingHash, err := chainhash.NewHashFromStr(
		"1037df510a7b243d1b92f05a4a488143af4f175f3254e3a5865a010be5cca761")
	require.NoError(t, err)
	fundingPoint := wire.OutPoint{Hash: *fundingHash, Index: 0}
	signDesc := &input.SignDescriptor{
		Output: parentOutput, WitnessScript: witnessScript,
		HashType: txscript.SigHashAll | txscript.SigHashForkID,
	}
	signDesc.KeyDesc.PubKey = key
	kid := makeKidOutput(&previous, &fundingPoint, 4,
		input.CommitmentTimeLock, signDesc, 0, fn.None[int32]())
	require.NoError(t, store.Incubate([]kidOutput{kid}, nil))
	kid.SetConfHeight(inputData.ParentHeight)
	require.NoError(t, store.PreschoolToKinder(&kid, 0))
	marker, err := store.CreateSweepOffer(&kid, *blockHash)
	require.NoError(t, err)
	admission := sweep.NurseryAdmission{OutPoint: marker.OutPoint,
		Generation: marker.Generation, Token: marker.AdmissionToken}
	require.NoError(t, store.AcknowledgeSweeperAdmission(admission))
	require.NoError(t, store.RecordMarkerLinkedPublishIntent(
		&signedSweep, []sweep.NurseryAdmission{admission}))
	require.NoError(t, channelDB.Close())
	require.NoError(t, os.Chmod(filepath.Join(channelDir, "channel.db"), 0600))

	walletPath := filepath.Join(walletDir, "wallet.db")
	walletDB, err := walletdb.Create("bdb", walletPath, false,
		time.Second, false)
	require.NoError(t, err)
	record, err := wtxmgr.NewTxRecordFromMsgTx(
		&signedSweep, time.Unix(123, 0))
	require.NoError(t, err)
	require.NoError(t, walletdb.Update(walletDB,
		func(tx walletdb.ReadWriteTx) error {
			ns, err := tx.CreateTopLevelBucket([]byte("wtxmgr"))
			if err != nil {
				return err
			}
			if err := wtxmgr.Create(ns); err != nil {
				return err
			}
			walletStore, err := wtxmgr.Open(
				ns, &chaincfg.BTGRegressionNetParams)
			if err != nil {
				return err
			}
			return walletStore.InsertTx(ns, record, nil)
		}))
	require.NoError(t, walletDB.Close())
	require.NoError(t, os.Chmod(walletPath, 0600))
	t.Log("constructed current-schema marker/v2 and exact native sweep wallet pair; clearance=false")
}
