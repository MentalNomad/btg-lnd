package lnwallet

import (
	"bytes"
	"testing"

	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
	"github.com/stretchr/testify/require"
)

func TestCandidateUpfrontShutdownAcceptsSegwitV0Only(t *testing.T) {
	t.Parallel()

	params := &chaincfg.RegressionNetParams
	p2wpkh := append([]byte{0x00, 0x14}, bytes.Repeat([]byte{0x01}, 20)...)
	p2wsh := append([]byte{0x00, 0x20}, bytes.Repeat([]byte{0x02}, 32)...)
	p2tr := append([]byte{0x51, 0x20}, bytes.Repeat([]byte{0x03}, 32)...)

	require.True(t, ValidateUpfrontShutdown(p2wpkh, params))
	require.True(t, ValidateUpfrontShutdown(p2wsh, params))
	require.False(t, ValidateUpfrontShutdown(p2tr, params))
}

func TestValidateBTGCandidateRecipientOutputs(t *testing.T) {
	t.Parallel()

	v0, err := txscript.NewScriptBuilder().AddOp(txscript.OP_0).
		AddData(make([]byte, 20)).Script()
	if err != nil {
		t.Fatal(err)
	}
	v1, err := txscript.NewScriptBuilder().AddOp(txscript.OP_1).
		AddData(make([]byte, 32)).Script()
	if err != nil {
		t.Fatal(err)
	}
	v2, err := txscript.NewScriptBuilder().AddOp(txscript.OP_2).
		AddData(make([]byte, 32)).Script()
	if err != nil {
		t.Fatal(err)
	}
	v0P2WSH, err := txscript.NewScriptBuilder().AddOp(txscript.OP_0).
		AddData(make([]byte, 32)).Script()
	if err != nil {
		t.Fatal(err)
	}
	p2pkhAddr, err := btcutil.NewAddressPubKeyHash(
		make([]byte, 20), &chaincfg.BTGRegressionNetParams,
	)
	if err != nil {
		t.Fatal(err)
	}
	p2pkhScript, err := txscript.PayToAddrScript(p2pkhAddr)
	if err != nil {
		t.Fatal(err)
	}
	p2shAddr, err := btcutil.NewAddressScriptHash(
		p2pkhScript, &chaincfg.BTGRegressionNetParams,
	)
	if err != nil {
		t.Fatal(err)
	}
	p2shScript, err := txscript.PayToAddrScript(p2shAddr)
	if err != nil {
		t.Fatal(err)
	}
	opReturnScript, err := txscript.NewScriptBuilder().
		AddOp(txscript.OP_RETURN).AddData([]byte("memo")).Script()
	if err != nil {
		t.Fatal(err)
	}
	opTrueScript := []byte{txscript.OP_TRUE}

	tests := []struct {
		name       string
		params     *chaincfg.Params
		pkScript   []byte
		wantReject bool
	}{
		{
			name:       "candidate native witness v0",
			params:     &chaincfg.BTGRegressionNetParams,
			pkScript:   v0,
			wantReject: false,
		},
		{
			name:       "candidate witness v0 P2WSH",
			params:     &chaincfg.BTGRegressionNetParams,
			pkScript:   v0P2WSH,
			wantReject: false,
		},
		{
			name:       "candidate taproot v1",
			params:     &chaincfg.BTGRegressionNetParams,
			pkScript:   v1,
			wantReject: true,
		},
		{
			name:       "candidate future witness v2",
			params:     &chaincfg.BTGRegressionNetParams,
			pkScript:   v2,
			wantReject: true,
		},
		{
			name:       "candidate P2PKH output",
			params:     &chaincfg.BTGRegressionNetParams,
			pkScript:   p2pkhScript,
			wantReject: false,
		},
		{
			name:       "candidate P2SH output",
			params:     &chaincfg.BTGRegressionNetParams,
			pkScript:   p2shScript,
			wantReject: false,
		},
		{
			name:       "candidate OP_RETURN output",
			params:     &chaincfg.BTGRegressionNetParams,
			pkScript:   opReturnScript,
			wantReject: false,
		},
		{
			name:       "candidate OP_TRUE output",
			params:     &chaincfg.BTGRegressionNetParams,
			pkScript:   opTrueScript,
			wantReject: false,
		},
		{
			name:       "bitcoin taproot default unchanged",
			params:     &chaincfg.RegressionNetParams,
			pkScript:   v1,
			wantReject: false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := ValidateBTGCandidateRecipientOutputs(
				test.params, []*wire.TxOut{{PkScript: test.pkScript}},
			)
			if test.wantReject && err == nil {
				t.Fatal("expected recipient output rejection")
			}
			if !test.wantReject && err != nil {
				t.Fatalf("unexpected recipient output rejection: %v", err)
			}
		})
	}
}
