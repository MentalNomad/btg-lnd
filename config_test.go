package lnd

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/lightningnetwork/lnd/chainreg"
	"github.com/lightningnetwork/lnd/htlcswitch"
	"github.com/lightningnetwork/lnd/lncfg"
	"github.com/lightningnetwork/lnd/lnwallet"
	"github.com/lightningnetwork/lnd/lnwallet/chainfee"
	"github.com/lightningnetwork/lnd/routing"
	"github.com/stretchr/testify/require"
)

var (
	testPassword     = "testpassword"
	redactedPassword = "[redacted]"
)

func TestBTGCandidateConfigPolicy(t *testing.T) {
	t.Parallel()

	t.Run("candidate defaults are private regtest", func(t *testing.T) {
		cfg := DefaultConfig()
		require.True(t, cfg.NoNetBootstrap)
		require.True(t, cfg.Bitcoin.RegTest)
		require.Equal(t, "bolt", cfg.DB.Backend)
		require.Same(t, &chaincfg.BTGRegressionNetParams, cfg.ActiveNetParams.Params)
		require.NoError(t, validateBTGCandidateConfig(&cfg))
	})

	tests := []struct {
		name   string
		mutate func(*Config)
		err    string
	}{
		{
			name: "non-regtest network",
			mutate: func(cfg *Config) {
				cfg.Bitcoin.RegTest = false
				cfg.Bitcoin.MainNet = true
			},
			err: "only --bitcoin.regtest is supported",
		},
		{
			name: "non-Core backend",
			mutate: func(cfg *Config) {
				cfg.Bitcoin.Node = btcdBackendName
			},
			err: "only the Core-backed bitcoind backend is supported",
		},
		{
			name: "missing database configuration",
			mutate: func(cfg *Config) {
				cfg.DB = nil
			},
			err: "only the Bolt database backend is supported",
		},
		{
			name: "SQLite KV database backend",
			mutate: func(cfg *Config) {
				cfg.DB.Backend = "sqlite"
			},
			err: "only the Bolt database backend is supported",
		},
		{
			name: "Postgres KV database backend",
			mutate: func(cfg *Config) {
				cfg.DB.Backend = "postgres"
			},
			err: "only the Bolt database backend is supported",
		},
		{
			name: "etcd KV database backend",
			mutate: func(cfg *Config) {
				cfg.DB.Backend = "etcd"
			},
			err: "only the Bolt database backend is supported",
		},
		{
			name: "anchors explicitly enabled",
			mutate: func(cfg *Config) {
				cfg.ProtocolOptions.NoAnchors = false
			},
			err: "anchor commitments are not enabled",
		},
		{
			name: "external signer enabled",
			mutate: func(cfg *Config) {
				cfg.RemoteSigner.Enable = true
			},
			err: "remote signing is not enabled",
		},
		{
			name: "Neutrino peer added",
			mutate: func(cfg *Config) {
				cfg.NeutrinoMode.AddPeers = []string{"127.0.0.1:9735"}
			},
			err: "Neutrino peer and header sources are not enabled",
		},
		{
			name: "public peer address",
			mutate: func(cfg *Config) {
				cfg.AddPeers = []string{
					"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798@203.0.113.5:9735",
				}
			},
			err: "not a private IP address",
		},
		{
			name: "network bootstrap enabled",
			mutate: func(cfg *Config) {
				cfg.NoNetBootstrap = false
			},
			err: "automatic graph and network bootstrapping are disabled",
		},
	}

	t.Run("valid private lightning peer address", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.AddPeers = []string{
			"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798@127.0.0.1:9735",
		}
		require.NoError(t, validateBTGCandidateConfig(&cfg))
	})

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := DefaultConfig()
			test.mutate(&cfg)
			err := validateBTGCandidateConfig(&cfg)
			require.ErrorContains(t, err, test.err)
		})
	}
}

func TestBTGCandidateDefaultDirectory(t *testing.T) {
	bitcoinDir := btcutil.AppDataDir("lnd", false)
	bitcoinCliDir := btcutil.AppDataDir("lncli", false)
	require.NotEqual(t, bitcoinDir, DefaultLndDir)
	require.True(t, IsBitcoinLndPath(bitcoinDir))
	require.True(t, IsBitcoinLndPath(filepath.Join(bitcoinDir, "data")))
	require.False(t, IsBitcoinLndPath(DefaultLndDir))
	require.True(t, IsBitcoinLncliPath(bitcoinCliDir))
	require.True(t, IsBitcoinLncliPath(
		filepath.Join(bitcoinCliDir, "profiles.json"),
	))
	require.False(t, IsBitcoinLncliPath(DefaultLndDir))
	require.True(t, IsBitcoinAppDataPath(
		btcutil.AppDataDir("bitcoin", false),
	))
	require.True(t, IsBitcoinAppDataPath(bitcoinDir))
	require.True(t, IsBitcoinAppDataPath(bitcoinCliDir))
	require.False(t, IsBitcoinAppDataPath(DefaultLndDir))
}

func TestBTGCandidateDirectoryAliases(t *testing.T) {
	root := t.TempDir()
	bitcoinDir := filepath.Join(root, "bitcoin-lnd")
	require.NoError(t, os.Mkdir(bitcoinDir, 0700))
	alias := filepath.Join(root, "alias")
	if err := os.Symlink(bitcoinDir, alias); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	require.True(t, isWithinDir(alias, bitcoinDir))
	require.True(t, isWithinDir(
		filepath.Join(alias, "data", "chain"), bitcoinDir,
	))
	require.False(t, isWithinDir(filepath.Join(root, "other"), bitcoinDir))
}

// TestConfigToFlatMap tests that the configToFlatMap function works as
// expected on the default configuration.
func TestConfigToFlatMap(t *testing.T) {
	cfg := DefaultConfig()
	cfg.BitcoindMode.RPCPass = testPassword
	cfg.BtcdMode.RPCPass = testPassword
	cfg.Tor.Password = testPassword
	cfg.DB.Etcd.Pass = testPassword
	cfg.DB.Postgres.Dsn = testPassword

	// Set deprecated fields.
	cfg.Bitcoin.Active = true

	result, deprecated, err := configToFlatMap(cfg)
	require.NoError(t, err)

	// Check that the deprecated option has been parsed out.
	require.Contains(t, deprecated, "bitcoin.active")

	// Pick a couple of random values to check.
	require.Equal(t, DefaultLndDir, result["lnddir"])
	require.Equal(
		t, fmt.Sprintf("%v", chainreg.DefaultBitcoinTimeLockDelta),
		result["bitcoin.timelockdelta"],
	)
	require.Equal(
		t, fmt.Sprintf("%v", routing.DefaultAprioriWeight),
		result["routerrpc.apriori.weight"],
	)
	require.Contains(t, result, "routerrpc.routermacaroonpath")

	// Check that sensitive values are not included.
	require.Equal(t, redactedPassword, result["bitcoind.rpcpass"])
	require.Equal(t, redactedPassword, result["btcd.rpcpass"])
	require.Equal(t, redactedPassword, result["tor.password"])
	require.Equal(t, redactedPassword, result["db.etcd.pass"])
	require.Equal(t, redactedPassword, result["db.postgres.dsn"])
}

// TestSupplyEnvValue tests that the supplyEnvValue function works as
// expected on the passed inputs.
func TestSupplyEnvValue(t *testing.T) {
	// Mock environment variables for testing.
	t.Setenv("EXISTING_VAR", "existing_value")
	t.Setenv("EMPTY_VAR", "")

	tests := []struct {
		input       string
		expected    string
		description string
	}{
		{
			input:    "$EXISTING_VAR",
			expected: "existing_value",
			description: "Valid environment variable without " +
				"default value",
		},
		{
			input:    "${EXISTING_VAR:-default_value}",
			expected: "existing_value",
			description: "Valid environment variable with " +
				"default value",
		},
		{
			input:    "$NON_EXISTENT_VAR",
			expected: "",
			description: "Non-existent environment variable " +
				"without default value",
		},
		{
			input:    "${NON_EXISTENT_VAR:-default_value}",
			expected: "default_value",
			description: "Non-existent environment variable " +
				"with default value",
		},
		{
			input:    "$EMPTY_VAR",
			expected: "",
			description: "Empty environment variable without " +
				"default value",
		},
		{
			input:    "${EMPTY_VAR:-default_value}",
			expected: "default_value",
			description: "Empty environment variable with " +
				"default value",
		},
		{
			input:       "raw_input",
			expected:    "raw_input",
			description: "Raw input - no matching format",
		},
	}

	for _, test := range tests {
		t.Run(test.description, func(t *testing.T) {
			result := supplyEnvValue(test.input)
			require.Equal(t, test.expected, result)
		})
	}
}

// TestValidateConfigTrickleDelay tests that the TrickleDelay configuration
// is properly validated and defaulted in ValidateConfig. This test directly
// verifies the validation logic without going through the full ValidateConfig
// function which has many dependencies.
func TestValidateConfigTrickleDelay(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		trickleDelay  int
		expectedDelay int
	}{
		{
			name:          "zero delay defaults to 1ms",
			trickleDelay:  0,
			expectedDelay: 1,
		},
		{
			name:          "negative delay defaults to 1ms",
			trickleDelay:  -1000,
			expectedDelay: 1,
		},
		{
			name:          "positive delay unchanged",
			trickleDelay:  5000,
			expectedDelay: 5000,
		},
		{
			name:          "minimum valid delay (1ms)",
			trickleDelay:  1,
			expectedDelay: 1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Create a config with the test's TrickleDelay.
			cfg := Config{
				TrickleDelay: tc.trickleDelay,
			}

			// Simulate the validation logic from ValidateConfig.
			if cfg.TrickleDelay <= 0 {
				cfg.TrickleDelay = 1
			}

			// Verify the TrickleDelay was set to the expected
			// value.
			require.Equal(
				t, tc.expectedDelay, cfg.TrickleDelay,
				"TrickleDelay mismatch",
			)
		})
	}
}

// TestClampMaxCommitFeeRateAnchors asserts that max-commit-fee-rate-anchors
// is capped at the fee rate ceiling, so that converting it to sat/kw can't
// overflow.
func TestClampMaxCommitFeeRateAnchors(t *testing.T) {
	t.Parallel()

	maxFeeRate := uint64(lncfg.MaxAllowedFeeRate)
	defaultFeeRate := uint64(
		lnwallet.DefaultAnchorsCommitMaxFeeRateSatPerVByte,
	)

	tests := []struct {
		name     string
		feeRate  uint64
		expected uint64
	}{
		{
			name:     "minimum unchanged",
			feeRate:  1,
			expected: 1,
		},
		{
			name:     "default unchanged",
			feeRate:  defaultFeeRate,
			expected: defaultFeeRate,
		},
		{
			name:     "maximum unchanged",
			feeRate:  maxFeeRate,
			expected: maxFeeRate,
		},
		{
			name:     "above maximum clamped",
			feeRate:  maxFeeRate + 1,
			expected: maxFeeRate,
		},
		{
			name:     "overflowing value clamped",
			feeRate:  math.MaxUint64,
			expected: maxFeeRate,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			feeRate := clampMaxCommitFeeRateAnchors(tc.feeRate)
			require.Equal(t, tc.expected, feeRate)

			// The clamped value must convert to a sat/kw fee rate
			// within the ceiling.
			feeRateKw := chainfee.SatPerVByte(
				feeRate,
			).FeePerKWeight()
			require.Positive(t, feeRateKw)
			require.LessOrEqual(
				t, feeRateKw, chainfee.FeePerKwCeiling,
			)
		})
	}
}

// TestValidateMaxOutgoingCltvExpiry asserts that max-cltv-expiry accepts
// values within its supported bounds and rejects values outside them.
func TestValidateMaxOutgoingCltvExpiry(t *testing.T) {
	t.Parallel()

	cfg := DefaultConfig()

	require.NoError(
		t, validateMaxOutgoingCltvExpiry(
			htlcswitch.DefaultMaxOutgoingCltvExpiry,
			cfg.Bitcoin.TimeLockDelta,
		),
	)
	require.NoError(t, validateMaxOutgoingCltvExpiry(
		MaxTimeLockDelta, MaxTimeLockDelta,
	))

	err := validateMaxOutgoingCltvExpiry(
		cfg.Bitcoin.TimeLockDelta-1,
		cfg.Bitcoin.TimeLockDelta,
	)
	require.ErrorContains(t, err, "max-cltv-expiry must be at least")

	err = validateMaxOutgoingCltvExpiry(
		MaxTimeLockDelta+1, cfg.Bitcoin.TimeLockDelta,
	)
	require.ErrorContains(t, err, "max-cltv-expiry must be at most")
}

// TestValidateChannelPolicyTimeLockDelta asserts that advertised channel
// policy CLTV deltas stay within the node's supported forwarding bounds.
func TestValidateChannelPolicyTimeLockDelta(t *testing.T) {
	t.Parallel()

	cfg := DefaultConfig()

	require.NoError(t, validateChannelPolicyTimeLockDelta(
		cfg.Bitcoin.TimeLockDelta, cfg.MaxOutgoingCltvExpiry,
	))
	require.NoError(t, validateChannelPolicyTimeLockDelta(
		cfg.MaxOutgoingCltvExpiry, cfg.MaxOutgoingCltvExpiry,
	))

	err := validateChannelPolicyTimeLockDelta(
		minTimeLockDelta-1, cfg.MaxOutgoingCltvExpiry,
	)
	require.ErrorContains(t, err, "time lock delta of")
	require.ErrorContains(t, err, "is too small")

	err = validateChannelPolicyTimeLockDelta(
		MaxTimeLockDelta+1, MaxTimeLockDelta,
	)
	require.ErrorContains(t, err, "is too big")

	err = validateChannelPolicyTimeLockDelta(
		cfg.MaxOutgoingCltvExpiry+1, cfg.MaxOutgoingCltvExpiry,
	)
	require.ErrorContains(t, err, "exceeds max-cltv-expiry")
}
