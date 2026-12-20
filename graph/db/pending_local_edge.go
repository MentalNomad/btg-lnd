package graphdb

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/btcsuite/btcd/wire"
	"github.com/lightningnetwork/lnd/fn/v2"
	"github.com/lightningnetwork/lnd/graph/db/models"
	"github.com/lightningnetwork/lnd/kvdb"
	"github.com/lightningnetwork/lnd/lnwire"
	"github.com/lightningnetwork/lnd/sqldb/sqlc"
)

const (
	pendingLocalEdgeVersion = 1
	// SQL accepts opaque edge data beyond the old KV graph's 10 kB limit.
	// If a record exceeds this journal bound, disconnection fails before
	// deleting the live edge, preserving the source data.
	pendingLocalMaxOpaqueBytes = 1 << 20
	pendingLocalMaxRecordBytes = 2 << 20
)

// PendingLocalEdge holds the authenticated graph data removed by a funding
// block disconnect. The record must survive a process restart until its exact
// funding output can be checked on the replacement chain.
type PendingLocalEdge struct {
	Info     *models.ChannelEdgeInfo
	Policies [2]*models.ChannelEdgePolicy
}

func mergePendingLocalEdge(previous,
	current *PendingLocalEdge) *PendingLocalEdge {

	if previous == nil || previous.Info.ChannelID != current.Info.ChannelID ||
		previous.Info.ChannelPoint != current.Info.ChannelPoint ||
		previous.Info.ChainHash != current.Info.ChainHash {

		return current
	}

	for i, old := range previous.Policies {
		if old == nil {
			continue
		}
		newPolicy := current.Policies[i]
		if newPolicy == nil || newPolicy.LastUpdate.Before(old.LastUpdate) {
			current.Policies[i] = old
		}
	}

	return current
}

func encodePendingLocalEdge(pending *PendingLocalEdge) ([]byte, error) {
	if pending == nil || pending.Info == nil ||
		pending.Info.Version != lnwire.GossipVersion1 {

		return nil, fmt.Errorf("invalid pending local v1 edge")
	}

	var chanID [8]byte
	byteOrder.PutUint64(chanID[:], pending.Info.ChannelID)
	info, err := serializeChanEdgeInfoWithOpaqueLimit(
		pending.Info, chanID, pendingLocalMaxOpaqueBytes,
	)
	if err != nil {
		return nil, err
	}

	var encoded bytes.Buffer
	if err := encoded.WriteByte(pendingLocalEdgeVersion); err != nil {
		return nil, err
	}
	if err := wire.WriteVarBytes(&encoded, 0, info); err != nil {
		return nil, err
	}
	for _, policy := range pending.Policies {
		if policy == nil {
			if err := encoded.WriteByte(0); err != nil {
				return nil, err
			}
			continue
		}
		if policy.Version != lnwire.GossipVersion1 ||
			policy.ChannelID != pending.Info.ChannelID {

			return nil, fmt.Errorf("pending local policy mismatch")
		}
		if err := encoded.WriteByte(1); err != nil {
			return nil, err
		}
		var policyBytes bytes.Buffer
		if err := serializeChanEdgePolicyWithOpaqueLimit(
			&policyBytes, policy, policy.ToNode[:],
			pendingLocalMaxOpaqueBytes,
		); err != nil {
			return nil, err
		}
		if err := wire.WriteVarBytes(
			&encoded, 0, policyBytes.Bytes(),
		); err != nil {
			return nil, err
		}
		if policy.SecondPeer {
			if err := encoded.WriteByte(1); err != nil {
				return nil, err
			}
		} else if err := encoded.WriteByte(0); err != nil {
			return nil, err
		}
		var inboundFee lnwire.Fee
		var hasInboundFee bool
		policy.InboundFee.WhenSome(func(fee lnwire.Fee) {
			inboundFee = fee
			hasInboundFee = true
		})
		if !hasInboundFee {
			if err := encoded.WriteByte(0); err != nil {
				return nil, err
			}
			continue
		}
		if err := encoded.WriteByte(1); err != nil {
			return nil, err
		}
		if err := binary.Write(
			&encoded, byteOrder, inboundFee.BaseFee,
		); err != nil {
			return nil, err
		}
		if err := binary.Write(
			&encoded, byteOrder, inboundFee.FeeRate,
		); err != nil {
			return nil, err
		}
	}

	// The SQL graph may contain data outside the older KV decoder's
	// bounds, including malformed signatures. Verify that the exact bytes
	// can be replayed before the disconnect transaction deletes the live
	// edge; a codec mismatch must abort the whole transaction.
	result := encoded.Bytes()
	if _, err := decodePendingLocalEdge(result); err != nil {
		return nil, fmt.Errorf("pending edge is not replayable: %w", err)
	}
	return result, nil
}

func decodePendingLocalEdge(raw []byte) (*PendingLocalEdge, error) {
	r := bytes.NewReader(raw)
	version, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	if version != pendingLocalEdgeVersion {
		return nil, fmt.Errorf("unknown pending edge version %d", version)
	}
	infoBytes, err := wire.ReadVarBytes(
		r, 0, pendingLocalMaxRecordBytes, "pending edge",
	)
	if err != nil {
		return nil, err
	}
	info, err := deserializeChanEdgeInfoWithOpaqueLimit(
		bytes.NewReader(infoBytes), pendingLocalMaxOpaqueBytes,
	)
	if err != nil {
		return nil, err
	}
	pending := &PendingLocalEdge{Info: info}
	for i := range pending.Policies {
		present, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		if present == 0 {
			continue
		}
		if present != 1 {
			return nil, fmt.Errorf("invalid pending policy marker")
		}
		policyBytes, err := wire.ReadVarBytes(
			r, 0, pendingLocalMaxRecordBytes, "pending policy",
		)
		if err != nil {
			return nil, err
		}
		policy, err := deserializeChanEdgePolicyWithOpaqueLimit(
			bytes.NewReader(policyBytes),
			pendingLocalMaxOpaqueBytes+8,
		)
		if err != nil && !errors.Is(
			err, ErrEdgePolicyOptionalFieldNotFound,
		) && !errors.Is(err, ErrParsingExtraTLVBytes) {

			return nil, err
		}
		if policy == nil || policy.ChannelID != info.ChannelID {
			return nil, fmt.Errorf("pending policy channel mismatch")
		}
		secondPeer, err := r.ReadByte()
		if err != nil || secondPeer > 1 {
			return nil, fmt.Errorf("invalid pending peer flag")
		}
		policy.SecondPeer = secondPeer == 1
		inboundFlag, err := r.ReadByte()
		if err != nil || inboundFlag > 1 {
			return nil, fmt.Errorf("invalid pending inbound flag")
		}
		if inboundFlag == 1 {
			var fee lnwire.Fee
			if err := binary.Read(
				r, byteOrder, &fee.BaseFee,
			); err != nil {
				return nil, err
			}
			if err := binary.Read(
				r, byteOrder, &fee.FeeRate,
			); err != nil {
				return nil, err
			}
			policy.InboundFee = fn.Some(fee)
		}
		pending.Policies[i] = policy
	}
	if r.Len() != 0 {
		return nil, fmt.Errorf("trailing pending edge bytes")
	}

	return pending, nil
}

// ImportPendingLocalEdgesToSQL copies any KV recovery journal into an SQL
// migration transaction. KV records are left intact until SQL commits, so a
// failed or retried migration cannot strand a disconnected local channel.
func ImportPendingLocalEdgesToSQL(ctx context.Context, backend kvdb.Backend,
	tx *sqlc.Queries) error {

	return kvdb.View(backend, func(kvTx kvdb.RTx) error {
		meta := kvTx.ReadBucket(graphMetaBucket)
		if meta == nil {
			return nil
		}
		bucket := meta.NestedReadBucket(pendingLocalEdgeBucket)
		if bucket == nil {
			return nil
		}
		return bucket.ForEach(func(key, value []byte) error {
			edge, err := decodePendingLocalEdge(value)
			if err != nil {
				return err
			}
			if len(key) != 8 || byteOrder.Uint64(key) !=
				edge.Info.ChannelID {

				return fmt.Errorf("pending local edge key mismatch")
			}
			return tx.PutPendingLocalEdge(ctx, key, value)
		})
	}, func() {})
}
