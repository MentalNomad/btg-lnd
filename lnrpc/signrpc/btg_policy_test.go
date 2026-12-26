//go:build signrpc
// +build signrpc

package signrpc

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestBTGCandidateDisablesOnchainSignRPC(t *testing.T) {
	t.Parallel()

	server := &Server{}
	ctx := context.Background()

	_, err := server.SignOutputRaw(ctx, &SignReq{})
	require.ErrorContains(t, err, "not enabled in the BTG candidate")
	_, err = server.ComputeInputScript(ctx, &SignReq{})
	require.ErrorContains(t, err, "not enabled in the BTG candidate")
	_, err = server.MuSig2CombineKeys(ctx, &MuSig2CombineKeysRequest{})
	require.ErrorContains(t, err, "not enabled in the BTG candidate")
	_, err = server.MuSig2CreateSession(ctx, &MuSig2SessionRequest{})
	require.ErrorContains(t, err, "not enabled in the BTG candidate")
	_, err = server.MuSig2Sign(ctx, &MuSig2SignRequest{})
	require.ErrorContains(t, err, "not enabled in the BTG candidate")
}
