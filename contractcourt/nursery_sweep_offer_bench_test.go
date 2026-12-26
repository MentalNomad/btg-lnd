package contractcourt

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/wire"
	"github.com/lightningnetwork/lnd/channeldb"
	"github.com/lightningnetwork/lnd/input"
	"github.com/lightningnetwork/lnd/kvdb"
	"github.com/lightningnetwork/lnd/sweep"
	"github.com/stretchr/testify/require"
)

// BenchmarkNurseryMarkerLinkedIntent measures the full, currently unwired
// marker-to-journal path as unrelated nursery rows, batch inputs and tagged
// nursery inputs grow.
// Every timed operation records a distinct transaction intent. The synthetic
// inputs do not exercise witness validity or fee calculation.
func BenchmarkNurseryMarkerLinkedIntent(b *testing.B) {
	for _, rows := range []int{0, 100, 1000} {
		for _, inputs := range []int{1, 100} {
			tagCases := []int{1}
			if inputs == 100 {
				tagCases = []int{1, 10, 100}
			}
			for _, tags := range tagCases {
				name := fmt.Sprintf("rows=%d/inputs=%d/tags=%d",
					rows, inputs, tags)
				b.Run(name, func(b *testing.B) {
					b.StopTimer()
					b.ReportAllocs()
					db := channeldb.OpenForTesting(b, b.TempDir())
					store, err := NewNurseryStore(&chainHash, db)
					require.NoError(b, err)
					template := kidOutputs[0]
					template.witnessType = input.HtlcAcceptedSuccessSecondLevel
					template.isHtlc = true
					template.blocksToMaturity = 144
					template.SetConfHeight(0)
					admissions := make([]sweep.NurseryAdmission, 0, tags)
					tx := wire.NewMsgTx(2)
					for j := 0; j < tags; j++ {
						kid := template
						if j > 0 {
							var hash chainhash.Hash
							binary.LittleEndian.PutUint32(hash[:4],
								uint32(j+4000))
							kid.outpoint = wire.OutPoint{Hash: hash}
						}
						require.NoError(b, store.Incubate(
							[]kidOutput{kid}, nil,
						))
						kid.SetConfHeight(2125)
						require.NoError(b, store.PreschoolToKinder(&kid, 0))
						marker, err := store.CreateSweepOffer(
							&kid, chainhash.Hash{5},
						)
						require.NoError(b, err)
						admission := sweep.NurseryAdmission{
							OutPoint:   kid.OutPoint(),
							Generation: marker.Generation,
							Token:      marker.AdmissionToken,
						}
						require.NoError(b,
							store.AcknowledgeSweeperAdmission(admission),
						)
						admissions = append(admissions, admission)
						tx.AddTxIn(&wire.TxIn{
							PreviousOutPoint: kid.OutPoint(),
							Witness:          wire.TxWitness{[]byte{1}},
						})
					}
					require.NoError(b, kvdb.Update(db,
						func(tx kvdb.RwTx) error {
							for i := 0; i < rows; i++ {
								var hash chainhash.Hash
								binary.LittleEndian.PutUint32(hash[:4],
									uint32(i+1000))
								point := wire.OutPoint{Hash: hash}
								other := template
								other.outpoint = point
								other.originChanPoint = point
								other.SetConfHeight(uint32(3000 + i - 144))
								var encoded bytes.Buffer
								if err := other.Encode(&encoded); err != nil {
									return err
								}
								key, err := prefixOutputKey(kndrPrefix, point)
								if err != nil {
									return err
								}
								chanBucket, err := store.createChannelBucket(
									tx, &point,
								)
								if err != nil {
									return err
								}
								if err := chanBucket.Put(key,
									encoded.Bytes()); err != nil {

									return err
								}
								heightBucket, err := store.createHeightChanBucket(
									tx, uint32(3000+i), &point,
								)
								if err != nil {
									return err
								}
								if err := heightBucket.Put(key, []byte{}); err != nil {

									return err
								}
							}
							return nil
						}, func() {},
					))
					for i := tags; i < inputs; i++ {
						var hash chainhash.Hash
						binary.LittleEndian.PutUint32(hash[:4],
							uint32(i+2000))
						tx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{Hash: hash}})
					}
					tx.AddTxOut(&wire.TxOut{
						Value: 1000, PkScript: []byte{0x51},
					})
					b.StartTimer()
					for i := 0; i < b.N; i++ {
						tx.LockTime = uint32(i + 1)
						if err := store.RecordMarkerLinkedPublishIntent(
							tx, admissions,
						); err != nil {
							b.Fatal(err)
						}
					}
				})
			}
		}
	}
}

// BenchmarkNurseryMarkerLinkedIntentParallel measures combined store and DB
// throughput when distinct linked intents for one accepted nursery offer are
// recorded concurrently. It does not isolate offerMu wait time from Bolt's
// single-writer cost or model a signed sweep and network publication.
func BenchmarkNurseryMarkerLinkedIntentParallel(b *testing.B) {
	b.StopTimer()
	b.ReportAllocs()
	db := channeldb.OpenForTesting(b, b.TempDir())
	store, err := NewNurseryStore(&chainHash, db)
	require.NoError(b, err)
	kid := kidOutputs[0]
	kid.witnessType = input.HtlcAcceptedSuccessSecondLevel
	kid.isHtlc = true
	kid.blocksToMaturity = 144
	kid.SetConfHeight(0)
	require.NoError(b, store.Incubate([]kidOutput{kid}, nil))
	kid.SetConfHeight(2125)
	require.NoError(b, store.PreschoolToKinder(&kid, 0))
	marker, err := store.CreateSweepOffer(&kid, chainhash.Hash{5})
	require.NoError(b, err)
	admission := sweep.NurseryAdmission{
		OutPoint: kid.OutPoint(), Generation: marker.Generation,
		Token: marker.AdmissionToken,
	}
	require.NoError(b, store.AcknowledgeSweeperAdmission(admission))
	base := wire.NewMsgTx(2)
	base.AddTxIn(&wire.TxIn{
		PreviousOutPoint: kid.OutPoint(),
		Witness:          wire.TxWitness{[]byte{1}},
	})
	for i := 1; i < 100; i++ {
		var hash chainhash.Hash
		binary.LittleEndian.PutUint32(hash[:4], uint32(i+2000))
		base.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{Hash: hash}})
	}
	base.AddTxOut(&wire.TxOut{Value: 1000, PkScript: []byte{0x51}})
	var sequence atomic.Uint32
	b.StartTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			tx := base.Copy()
			tx.LockTime = sequence.Add(1)
			if err := store.RecordMarkerLinkedPublishIntent(
				tx, []sweep.NurseryAdmission{admission},
			); err != nil {
				b.Errorf("record linked intent: %v", err)
				return
			}
		}
	})
}
