//go:build btglegacy && linux

package lnd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/wire"
	"github.com/lightningnetwork/lnd/chanbackup"
	"github.com/lightningnetwork/lnd/channeldb"
	"github.com/lightningnetwork/lnd/kvdb"
)

const (
	legacyRestoreRunRoot = legacyShellPrivateRoot + "/legacy-restore-20261023-01"
	legacyRestoreFixture = legacyRestoreRunRoot + "/fixture"
	legacyRestoreOutput  = legacyRestoreRunRoot + "/output"
)

var errLegacyRestoreWatch = errors.New("injected watcher registration failure")

type legacyRestoreWatcher struct {
	failNext   bool
	registered []wire.OutPoint
	beats      [][]wire.OutPoint
}

func (w *legacyRestoreWatcher) WatchNewChannel(channel *channeldb.OpenChannel) error {
	if !channel.HasChanStatus(channeldb.ChanStatusRestored) {
		return errors.New("watcher received a live channel")
	}
	if w.failNext {
		w.failNext = false
		return errLegacyRestoreWatch
	}
	w.registered = append(w.registered, channel.FundingOutpoint)
	return nil
}

func (w *legacyRestoreWatcher) RedispatchBlockbeat(points []wire.OutPoint) {
	w.beats = append(w.beats, append([]wire.OutPoint(nil), points...))
}

type legacyRestoreConnector struct {
	peer  *btcec.PublicKey
	count int
}

func (c *legacyRestoreConnector) ConnectPeer(peer *btcec.PublicKey,
	addrs []net.Addr) error {

	if peer == nil || !peer.IsEqual(c.peer) || len(addrs) == 0 {
		return errors.New("recovery connector peer/address mismatch")
	}
	c.count++
	return nil
}

// TestBTGLegacyFundedRestoreOrchestration exercises the real unpack/recover
// path on protected funded SCBs. Watcher and peer boundaries are recorded
// offline; no peer, chain notifier, DLP or sweep runs in this test.
func TestBTGLegacyFundedRestoreOrchestration(t *testing.T) {
	fixture := os.Getenv("BTG_LEGACY_RESTORE_FIXTURE")
	output := os.Getenv("BTG_LEGACY_RESTORE_OUTPUT")
	if fixture != legacyRestoreFixture || output != legacyRestoreOutput ||
		os.Getenv("HOME") != "/home/eg-build" {
		t.Fatal("reviewed private fixture/output environment is required")
	}
	for _, path := range []string{legacyShellPrivateRoot, legacyRestoreRunRoot,
		fixture, filepath.Join(fixture, "channeldb"), output} {
		if err := legacyShellCheckDir(path); err != nil {
			t.Fatal("protected fixture/output directory check failed")
		}
	}
	entries, err := os.ReadDir(output)
	if err != nil || len(entries) != 0 {
		t.Fatal("restore DB output must be fresh")
	}
	manifestPath := filepath.Join(fixture, "manifest.json")
	if err := legacyShellCheckFile(manifestPath); err != nil {
		t.Fatal("protected manifest check failed")
	}
	manifestBytes, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal("cannot read fixture manifest")
	}
	manifestHash := sha256.Sum256(manifestBytes)
	if hex.EncodeToString(manifestHash[:]) !=
		"f1e9f9fd9dc9d2422ab3e17a00191bf4f07d56a6e8109247043286c00c6e3e19" {

		t.Fatal("funded donor manifest changed")
	}
	var manifest legacyShellManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil ||
		len(manifest.Channels) != 2 || manifest.DatabaseSHA256 !=
		"d961359e0bf6505a8f79db1ec490ac533dedddff6773aaab92768beb5063ccd3" {

		t.Fatal("funded donor metadata mismatch")
	}
	originalDB := filepath.Join(fixture, "channeldb", "channel.db")
	if err := legacyShellCheckFile(originalDB); err != nil {
		t.Fatal("protected donor DB check failed")
	}
	before, err := legacyShellFileHash(originalDB)
	if err != nil || before != manifest.DatabaseSHA256 {
		t.Fatal("funded donor DB changed")
	}
	seedPath := filepath.Join(fixture, "local-hd-seed.bin")
	if err := legacyShellCheckFile(seedPath); err != nil {
		t.Fatal("protected fixture seed check failed")
	}
	seedBytes, err := os.ReadFile(seedPath)
	if err != nil || len(seedBytes) != 32 {
		t.Fatal("fixture seed unavailable")
	}
	var seed [32]byte
	copy(seed[:], seedBytes)
	clear(seedBytes)
	defer clear(seed[:])
	ring := legacyShellSeedRing{seed: seed}

	var packed chanbackup.PackedSingles
	points := make([]wire.OutPoint, 0, 2)
	var peer *btcec.PublicKey
	for _, expected := range manifest.Channels {
		if expected.SCBFile != "default-single.scb" &&
			expected.SCBFile != "tweakless-single.scb" {

			t.Fatal("unexpected funded SCB name")
		}
		scbPath := filepath.Join(fixture, expected.SCBFile)
		if err := legacyShellCheckFile(scbPath); err != nil {
			t.Fatal("protected SCB check failed")
		}
		scb, err := os.ReadFile(scbPath)
		if err != nil {
			t.Fatal("cannot read funded SCB")
		}
		hash := sha256.Sum256(scb)
		if hex.EncodeToString(hash[:]) != expected.SCBSHA256 {
			t.Fatal("funded SCB changed")
		}
		unpacked, err := (chanbackup.PackedSingles{scb}).Unpack(ring)
		if err != nil || len(unpacked) != 1 {
			t.Fatal("funded SCB authentication failed")
		}
		backup := unpacked[0]
		if backup.FundingOutpoint.String() != expected.FundingOutpoint ||
			backup.ChainHash.String() != expected.ChainHash ||
			backup.ShortChannelID.String() != expected.ShortChannelID ||
			int64(backup.Capacity) != expected.CapacitySats ||
			uint8(backup.Version) != expected.SCBVersion ||
			hex.EncodeToString(backup.RemoteNodePub.SerializeCompressed()) !=
				expected.RemoteNodePub {

			t.Fatal("funded SCB public fields changed")
		}
		if peer == nil {
			peer = backup.RemoteNodePub
		} else if !peer.IsEqual(backup.RemoteNodePub) {
			t.Fatal("funded SCB peer identity mismatch")
		}
		points = append(points, backup.FundingOutpoint)
		packed = append(packed, scb)
	}
	if points[0] == points[1] {
		t.Fatal("duplicate funded channel point")
	}
	if err := os.Mkdir(filepath.Join(output, "db"), 0700); err != nil {
		t.Fatal("fresh private restore DB target unavailable")
	}
	openDB := func() (*channeldb.DB, error) {
		backend, err := kvdb.GetBoltBackend(&kvdb.BoltBackendConfig{
			DBPath: filepath.Join(output, "db"), DBFileName: "channel.db",
			NoFreelistSync: true, AutoCompact: false,
			DBTimeout: kvdb.DefaultDBTimeout,
		})
		if err != nil {
			return nil, err
		}
		return channeldb.CreateWithBackend(backend)
	}
	db, err := openDB()
	if err != nil {
		t.Fatal("fresh restore DB creation failed")
	}
	watcher := &legacyRestoreWatcher{failNext: true}
	connector := &legacyRestoreConnector{peer: peer}
	restorer := &chanDBRestorer{
		db: db.ChannelStateDB(), secretKeys: ring, chainArb: watcher,
	}
	count, err := chanbackup.UnpackAndRecoverSingles(
		packed, ring, restorer, connector,
	)
	if count != 0 || !errors.Is(err, errLegacyRestoreWatch) ||
		len(watcher.registered) != 0 || len(watcher.beats) != 0 ||
		connector.count != 0 {

		t.Fatal("injected watcher failure did not stop recovery")
	}
	channels, err := db.ChannelStateDB().FetchAllChannels()
	if err != nil || len(channels) != 1 ||
		channels[0].FundingOutpoint != points[0] ||
		!channels[0].HasChanStatus(channeldb.ChanStatusRestored) {

		t.Fatal("failed watcher did not retain one guarded shell")
	}
	// A different SCB for the same outpoint must reach Recover as an
	// error, without watcher registration or a peer connection.
	unpacked, err := (chanbackup.PackedSingles{packed[0]}).Unpack(ring)
	if err != nil || len(unpacked) != 1 {
		t.Fatal("cannot unpack funded conflict control")
	}
	conflicting := unpacked[0]
	conflicting.Capacity++
	count, err = chanbackup.Recover(
		[]chanbackup.Single{conflicting}, restorer, connector,
	)
	if count != 0 || !errors.Is(err, channeldb.ErrRestoredShellConflict) ||
		!errors.Is(err, channeldb.ErrChanAlreadyExists) ||
		len(watcher.registered) != 0 || len(watcher.beats) != 0 ||
		connector.count != 0 {

		t.Fatal("conflicting funded shell was not rejected by Recover")
	}
	if err := db.Close(); err != nil {
		t.Fatal("first restore DB close failed")
	}
	db, err = openDB()
	if err != nil {
		t.Fatal("restore DB retry reopen failed")
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Error("restore DB final close failed")
		}
	}()
	restorer.db = db.ChannelStateDB()
	count, err = chanbackup.UnpackAndRecoverSingles(
		packed, ring, restorer, connector,
	)
	if err != nil || count != 2 || len(watcher.registered) != 2 ||
		len(watcher.beats) != 2 || connector.count != 2 {

		t.Fatal("funded SCB recovery retry orchestration failed")
	}
	for i := range points {
		if watcher.registered[i] != points[i] ||
			len(watcher.beats[i]) != 1 ||
			watcher.beats[i][0] != points[i] {

			t.Fatal("watcher/blockbeat channel point mismatch")
		}
	}
	channels, err = db.ChannelStateDB().FetchAllChannels()
	if err != nil || len(channels) != 2 {
		t.Fatal("restored shell count after retry mismatch")
	}
	live, err := db.ChannelStateDB().FetchAllOpenChannels()
	if err != nil || len(live) != 0 {
		t.Fatal("restored shell entered live-channel listing")
	}
	for _, point := range points {
		channel, err := db.ChannelStateDB().FetchChannel(point)
		if err != nil || !channel.HasChanStatus(channeldb.ChanStatusRestored) {
			t.Fatal("persisted retry channel missing or live")
		}
	}
	known, addrs, err := db.AddrsForNode(context.Background(), peer)
	if err != nil || !known || len(addrs) == 0 {
		t.Fatal("restored peer address missing")
	}
	after, err := legacyShellFileHash(originalDB)
	if err != nil || after != before {
		t.Fatal("funded donor DB changed during restore orchestration")
	}
	t.Log("two funded legacy SCBs survived watcher failure and completed offline recovery orchestration retry")
}
