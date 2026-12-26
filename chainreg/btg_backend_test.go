package chainreg

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcjson"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/rpcclient"
	"github.com/stretchr/testify/require"
)

func TestBTGBackendRequiredCapabilities(t *testing.T) {
	t.Parallel()

	validInfo := func() *btcjson.GetBlockChainInfoResult {
		return &btcjson.GetBlockChainInfoResult{
			Chain:  "regtest",
			Blocks: 2017,
			UnifiedSoftForks: &btcjson.UnifiedSoftForks{
				SoftForks: map[string]*btcjson.UnifiedSoftFork{
					"csv":    {Active: true},
					"segwit": {Active: true},
				},
			},
		}
	}
	params := &chaincfg.BTGRegressionNetParams
	require.NoError(t, validateBTGBackendInfo(validInfo(), params))
	boundary := validInfo()
	boundary.Blocks = int32(*params.BTGActivationHeight)
	require.NoError(t, validateBTGBackendInfo(boundary, params))

	tests := []struct {
		name string
		edit func(*btcjson.GetBlockChainInfoResult)
	}{
		{"wrong chain", func(info *btcjson.GetBlockChainInfoResult) { info.Chain = "main" }},
		{"before fork", func(info *btcjson.GetBlockChainInfoResult) { info.Blocks = 1999 }},
		{"negative height", func(info *btcjson.GetBlockChainInfoResult) { info.Blocks = -1 }},
		{"missing deployments", func(info *btcjson.GetBlockChainInfoResult) { info.UnifiedSoftForks = nil }},
		{"missing csv", func(info *btcjson.GetBlockChainInfoResult) { delete(info.UnifiedSoftForks.SoftForks, "csv") }},
		{"inactive csv", func(info *btcjson.GetBlockChainInfoResult) { info.UnifiedSoftForks.SoftForks["csv"].Active = false }},
		{"nil segwit", func(info *btcjson.GetBlockChainInfoResult) { info.UnifiedSoftForks.SoftForks["segwit"] = nil }},
		{"inactive segwit", func(info *btcjson.GetBlockChainInfoResult) { info.UnifiedSoftForks.SoftForks["segwit"].Active = false }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			info := validInfo()
			test.edit(info)
			require.Error(t, validateBTGBackendInfo(info, params))
		})
	}
	// Absent BTG context must never opt into the relaxed Taproot requirement.
	require.Error(t, validateBTGBackendInfo(validInfo(), nil))
	require.Error(t, validateBTGBackendInfo(validInfo(), &chaincfg.RegressionNetParams))
	require.Error(t, validateBTGBackendInfo(nil, params))
}

// Exercise the actual RPC decoder and network selector, not only the parsed
// deployment validator. The BTG product/version requires explicit context.
func TestBackendCapabilityContext(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		params     *chaincfg.Params
		btgProduct bool
		taproot    bool
		wantError  bool
	}{
		{"BTG v0 without taproot", &chaincfg.BTGRegressionNetParams, true, false, false},
		{"BTG v0 with taproot", &chaincfg.BTGRegressionNetParams, true, true, false},
		{"BTG rejects Satoshi product", &chaincfg.BTGRegressionNetParams, false, true, true},
		{"Bitcoin still requires taproot", &chaincfg.RegressionNetParams, false, false, true},
		{"Bitcoin taproot retained", &chaincfg.RegressionNetParams, false, true, false},
		{"shared Bitcoin realm does not infer BTG", &chaincfg.RegressionNetParams, true, false, true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var request struct {
					Method string          `json:"method"`
					ID     json.RawMessage `json:"id"`
				}
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
					http.Error(w, "invalid test request", http.StatusBadRequest)
					return
				}
				var result interface{}
				var rpcErr interface{}
				switch request.Method {
				case "getnetworkinfo":
					version, product := 220000, "/Satoshi:22.0.0/"
					if test.btgProduct {
						version, product = 210300, "/Bitcoin Gold:0.21.3/"
					}
					result = map[string]interface{}{"version": version, "subversion": product}
				case "getblockchaininfo":
					forks := map[string]interface{}{
						"csv":    map[string]interface{}{"active": true},
						"segwit": map[string]interface{}{"active": true},
					}
					if test.taproot {
						forks["taproot"] = map[string]interface{}{"active": true}
					}
					result = map[string]interface{}{"chain": "regtest", "blocks": 2017, "softforks": forks}
				default:
					rpcErr = map[string]interface{}{"code": -32601, "message": "Method not found"}
				}
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"result": result, "error": rpcErr, "id": request.ID,
				})
			}))
			defer server.Close()
			client, err := rpcclient.New(&rpcclient.ConnConfig{
				Host:       strings.TrimPrefix(server.URL, "http://"),
				User:       "fixture",
				Pass:       "fixture",
				DisableTLS: true, HTTPPostMode: true,
				BTGActivationHeight: test.params.BTGActivationHeight,
			}, nil)
			require.NoError(t, err)
			defer func() { client.Shutdown(); client.WaitForShutdown() }()
			err = checkBackendSupport(client, test.params)
			if test.wantError {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}
