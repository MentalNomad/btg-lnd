//go:build autopilotrpc
// +build autopilotrpc

package autopilotrpc

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestBTGCandidateCannotEnableAutopilot(t *testing.T) {
	t.Parallel()

	server := &Server{}
	_, err := server.ModifyStatus(
		context.Background(), &ModifyStatusRequest{Enable: true},
	)
	require.ErrorContains(t, err, "autopilot is not enabled in the BTG candidate")
}
