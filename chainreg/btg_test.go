package chainreg_test

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/btcutil/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/lightningnetwork/lnd/chainreg"
	"github.com/lightningnetwork/lnd/zpay32"
)

func TestBTGRegressionNetParamsIdentity(t *testing.T) {
	btg := chainreg.BTGRegressionNetParams
	bitcoin := chainreg.BitcoinRegTestNetParams

	if btg.Params != &chaincfg.BTGRegressionNetParams {
		t.Fatal("BTG chain context does not select BTG regression params")
	}
	if btg.CoinType != 1 || btg.Params.HDCoinType != 1 {
		t.Fatal("BTG regtest must retain test-coin derivation")
	}
	if btg.Params.Net != bitcoin.Params.Net ||
		btg.Params.GenesisHash == nil || bitcoin.Params.GenesisHash == nil ||
		*btg.Params.GenesisHash != *bitcoin.Params.GenesisHash {
		t.Fatal("historical regtest genesis and P2P magic must remain shared")
	}
	if btg.Params.Bech32HRPSegwit == bitcoin.Params.Bech32HRPSegwit {
		t.Fatal("BTG regtest SegWit addresses must use their own HRP")
	}
	if btg.RPCPort != "18445" {
		t.Fatalf("chainregistry must map BTG Core regtest to port 18443, got %s", btg.RPCPort)
	}

	seed := bytes.Repeat([]byte{0x31}, 32)
	btgMaster, err := hdkeychain.NewMaster(seed, btg.Params)
	if err != nil {
		t.Fatal(err)
	}
	bitcoinMaster, err := hdkeychain.NewMaster(seed, bitcoin.Params)
	if err != nil {
		t.Fatal(err)
	}
	path := []uint32{
		hdkeychain.HardenedKeyStart + 84,
		hdkeychain.HardenedKeyStart + btg.CoinType,
		hdkeychain.HardenedKeyStart,
		0,
		7,
	}
	for _, child := range path {
		btgMaster, err = btgMaster.Derive(child)
		if err != nil {
			t.Fatal(err)
		}
		bitcoinMaster, err = bitcoinMaster.Derive(child)
		if err != nil {
			t.Fatal(err)
		}
	}
	btgPub, err := btgMaster.ECPubKey()
	if err != nil {
		t.Fatal(err)
	}
	bitcoinPub, err := bitcoinMaster.ECPubKey()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(btgPub.SerializeCompressed(), bitcoinPub.SerializeCompressed()) {
		t.Fatal("BTG regression changed test-coin key derivation")
	}

	pkHash := btcutil.Hash160(btgPub.SerializeCompressed())
	btgAddr, err := btcutil.NewAddressWitnessPubKeyHash(pkHash, btg.Params)
	if err != nil {
		t.Fatal(err)
	}
	bitcoinAddr, err := btcutil.NewAddressWitnessPubKeyHash(pkHash, bitcoin.Params)
	if err != nil {
		t.Fatal(err)
	}
	if !btgAddr.IsForNet(btg.Params) || btgAddr.IsForNet(bitcoin.Params) ||
		!strings.HasPrefix(btgAddr.EncodeAddress(), btg.Params.Bech32HRPSegwit+"1") {
		t.Fatalf("BTG address has wrong network identity: %s", btgAddr)
	}
	if !bitcoinAddr.IsForNet(bitcoin.Params) || bitcoinAddr.IsForNet(btg.Params) {
		t.Fatalf("Bitcoin regression address was conflated with BTG: %s", bitcoinAddr)
	}

	var paymentHash [32]byte
	copy(paymentHash[:], bytes.Repeat([]byte{0x42}, 32))
	invoice, err := zpay32.NewInvoice(
		btg.Params, paymentHash, time.Unix(1_700_000_000, 0),
		zpay32.Description("BTG local identity test"),
	)
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := invoice.Encode(zpay32.MessageSigner{
		SignCompact: func(message []byte) ([]byte, error) {
			return ecdsa.SignCompact(
				privateKey, chainhash.HashB(message), true,
			), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(encoded, "ln"+btg.Params.Bech32HRPSegwit) {
		t.Fatalf("BTG invoice has wrong HRP: %s", encoded)
	}
	if _, err := zpay32.Decode(encoded, btg.Params); err != nil {
		t.Fatalf("BTG invoice did not decode under BTG params: %v", err)
	}
	if _, err := zpay32.Decode(encoded, bitcoin.Params); err == nil {
		t.Fatal("BTG invoice decoded under Bitcoin regtest params")
	}
}
