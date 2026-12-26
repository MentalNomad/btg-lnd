//go:build walletrpc
// +build walletrpc

package walletrpc

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestXCreateAccountCandidateGate verifies named accounts remain unavailable
// in the candidate regardless of build type, scope, or caller acknowledgement.
func TestXCreateAccountCandidateGate(t *testing.T) {
	t.Parallel()

	w := &WalletKit{}
	for _, addressType := range []AddressType{
		AddressType_UNKNOWN, AddressType_WITNESS_PUBKEY_HASH,
		AddressType_TAPROOT_PUBKEY,
	} {
		for _, acknowledged := range []bool{false, true} {
			_, err := w.XCreateAccount(t.Context(), &XCreateAccountRequest{
				Name:              "custom",
				AddressType:       addressType,
				IKnowWhatIAmDoing: acknowledged,
			})
			require.ErrorContains(t, err, "named wallet accounts are not enabled")
		}
	}
}
