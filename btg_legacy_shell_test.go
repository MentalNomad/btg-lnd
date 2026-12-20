//go:build btglegacy && linux

package lnd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcutil/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/lightningnetwork/lnd/chanbackup"
	"github.com/lightningnetwork/lnd/channeldb"
	"github.com/lightningnetwork/lnd/keychain"
	"github.com/lightningnetwork/lnd/kvdb"
	"github.com/lightningnetwork/lnd/shachain"
)

const (
	legacyShellPrivateRoot = "/home/eg-build/.btg-lightning/legacy-fixtures"
	legacyShellRunRoot     = legacyShellPrivateRoot + "/legacy-shell-20261023-03"
	legacyShellFixture     = legacyShellRunRoot + "/fixture"
	legacyShellOutput      = legacyShellRunRoot + "/output"
)

type legacyShellManifest struct {
	DatabaseSHA256 string `json:"database_sha256"`
	Channels       []struct {
		FundingOutpoint string            `json:"funding_outpoint"`
		SCBVersion      uint8             `json:"scb_version"`
		SCBFile         string            `json:"scb_file"`
		SCBSHA256       string            `json:"scb_sha256"`
		ChainHash       string            `json:"chain_hash"`
		ShortChannelID  string            `json:"short_channel_id"`
		CapacitySats    int64             `json:"capacity_sats"`
		RemoteNodePub   string            `json:"remote_node_pubkey_compressed"`
		KeyPaths        map[string]string `json:"key_paths"`
	} `json:"channels"`
}

// This ring derives only the historical synthetic fixture's BIP43 branch.
// Unused signing and ECDH operations fail closed; the legacy SCBs require
// DerivePrivKey, whereas later SCB formats would require a separate test.
type legacyShellSeedRing struct{ seed [32]byte }

func (r legacyShellSeedRing) private(loc keychain.KeyLocator) (*btcec.PrivateKey, error) {
	channelKey := loc.Family >= keychain.KeyFamilyMultiSig &&
		loc.Family <= keychain.KeyFamilyRevocationRoot &&
		(loc.Index == 1 || loc.Index == 2)
	backupKey := loc.Family == keychain.KeyFamilyBaseEncryption &&
		loc.Index == 0
	if !channelKey && !backupKey {
		return nil, errors.New("unexpected fixture key locator")
	}
	master, err := hdkeychain.NewMaster(r.seed[:], &chaincfg.RegressionNetParams)
	if err != nil {
		return nil, err
	}
	defer master.Zero()
	path := []uint32{
		keychain.BIP0043Purpose + hdkeychain.HardenedKeyStart,
		1 + hdkeychain.HardenedKeyStart,
		uint32(loc.Family) + hdkeychain.HardenedKeyStart,
		0, loc.Index,
	}
	key := master
	for _, child := range path {
		key, err = key.Derive(child)
		if err != nil {
			return nil, err
		}
	}
	defer key.Zero()
	return key.ECPrivKey()
}

func (r legacyShellSeedRing) DeriveNextKey(keychain.KeyFamily) (keychain.KeyDescriptor, error) {
	return keychain.KeyDescriptor{}, errors.New("unexpected next-key derivation")
}

func (r legacyShellSeedRing) DeriveKey(loc keychain.KeyLocator) (keychain.KeyDescriptor, error) {
	priv, err := r.private(loc)
	if err != nil {
		return keychain.KeyDescriptor{}, err
	}
	return keychain.KeyDescriptor{KeyLocator: loc, PubKey: priv.PubKey()}, nil
}

func (r legacyShellSeedRing) DerivePrivKey(desc keychain.KeyDescriptor) (*btcec.PrivateKey, error) {
	priv, err := r.private(desc.KeyLocator)
	if err != nil {
		return nil, err
	}
	if desc.PubKey == nil || !priv.PubKey().IsEqual(desc.PubKey) {
		return nil, errors.New("revocation-root descriptor key mismatch")
	}
	return priv, nil
}

func (legacyShellSeedRing) ECDH(keychain.KeyDescriptor, *btcec.PublicKey) ([32]byte, error) {
	return [32]byte{}, errors.New("unexpected ECDH for legacy SCB")
}

func (legacyShellSeedRing) SignMessage(keychain.KeyLocator, []byte, bool) (*ecdsa.Signature, error) {
	return nil, errors.New("unexpected signing")
}

func (legacyShellSeedRing) SignMessageCompact(keychain.KeyLocator, []byte, bool) ([]byte, error) {
	return nil, errors.New("unexpected signing")
}

func (legacyShellSeedRing) SignMessageSchnorr(keychain.KeyLocator, []byte, bool, []byte, []byte) (*schnorr.Signature, error) {
	return nil, errors.New("unexpected signing")
}

func legacyShellFileHash(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}

func legacyShellCheckDir(path string) error {
	for ancestor := path; ; ancestor = filepath.Dir(ancestor) {
		entry, err := os.Lstat(ancestor)
		if err != nil || !entry.IsDir() {
			return errors.New("private directory ancestor changed")
		}
		if ancestor == "/" {
			break
		}
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode().Perm() != 0700 || stat.Uid != 1000 {
		return errors.New("private directory owner/type/mode mismatch")
	}
	return nil
}

func legacyShellCheckFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 ||
		stat.Uid != 1000 || stat.Nlink != 1 {
		return errors.New("private file owner/type/mode/link mismatch")
	}
	return nil
}

func TestBTGLegacyFundedChannelShellRestore(t *testing.T) {
	fixture := os.Getenv("BTG_LEGACY_SHELL_FIXTURE")
	output := os.Getenv("BTG_LEGACY_SHELL_OUTPUT")
	if fixture != legacyShellFixture || output != legacyShellOutput ||
		os.Getenv("HOME") != "/home/eg-build" {
		t.Fatal("reviewed private fixture/output environment is required")
	}
	for _, path := range []string{legacyShellPrivateRoot, legacyShellRunRoot,
		fixture, filepath.Join(fixture, "channeldb"), output} {
		if err := legacyShellCheckDir(path); err != nil {
			t.Fatal("protected fixture/output directory check failed")
		}
	}
	entries, err := os.ReadDir(output)
	if err != nil || len(entries) != 0 {
		t.Fatal("shell DB output must be fresh")
	}
	if err := legacyShellCheckFile(filepath.Join(fixture, "manifest.json")); err != nil {
		t.Fatal("protected fixture manifest check failed")
	}
	manifestBytes, err := os.ReadFile(filepath.Join(fixture, "manifest.json"))
	if err != nil {
		t.Fatal("cannot read fixture manifest")
	}
	manifestHash := sha256.Sum256(manifestBytes)
	if hex.EncodeToString(manifestHash[:]) != "f1e9f9fd9dc9d2422ab3e17a00191bf4f07d56a6e8109247043286c00c6e3e19" {
		t.Fatal("funded donor manifest changed")
	}
	var m legacyShellManifest
	if err := json.Unmarshal(manifestBytes, &m); err != nil || len(m.Channels) != 2 ||
		m.DatabaseSHA256 != "d961359e0bf6505a8f79db1ec490ac533dedddff6773aaab92768beb5063ccd3" {
		t.Fatal("funded donor metadata mismatch")
	}
	originalDB := filepath.Join(fixture, "channeldb", "channel.db")
	if err := legacyShellCheckFile(originalDB); err != nil {
		t.Fatal("protected fixture DB check failed")
	}
	before, err := legacyShellFileHash(originalDB)
	if err != nil || before != m.DatabaseSHA256 {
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
	restorer := chanDBRestorer{secretKeys: ring}
	shells := make([]*channeldb.ChannelShell, 0, 2)
	seen := make(map[string]bool)
	for _, expected := range m.Channels {
		if seen[expected.FundingOutpoint] {
			t.Fatal("duplicate expected channel")
		}
		seen[expected.FundingOutpoint] = true
		if (expected.SCBFile != "default-single.scb" &&
			expected.SCBFile != "tweakless-single.scb") ||
			(expected.SCBVersion != 0 && expected.SCBVersion != 1) {
			t.Fatal("unexpected fixture SCB metadata")
		}
		if err := legacyShellCheckFile(filepath.Join(fixture, expected.SCBFile)); err != nil {
			t.Fatal("protected SCB file check failed")
		}
		packed, err := os.ReadFile(filepath.Join(fixture, expected.SCBFile))
		if err != nil {
			t.Fatal("cannot read funded SCB")
		}
		h := sha256.Sum256(packed)
		if hex.EncodeToString(h[:]) != expected.SCBSHA256 {
			t.Fatal("funded SCB changed")
		}
		backups, err := (chanbackup.PackedSingles{packed}).Unpack(ring)
		if err != nil || len(backups) != 1 {
			t.Fatal("funded SCB decryption failed")
		}
		backup := backups[0]
		if uint8(backup.Version) != expected.SCBVersion ||
			backup.ChainHash.String() != expected.ChainHash ||
			backup.FundingOutpoint.String() != expected.FundingOutpoint ||
			backup.ShortChannelID.String() != expected.ShortChannelID ||
			int64(backup.Capacity) != expected.CapacitySats ||
			hex.EncodeToString(backup.RemoteNodePub.SerializeCompressed()) != expected.RemoteNodePub ||
			backup.ShaChainRootDesc.PubKey == nil {
			t.Fatal("funded SCB public field mismatch")
		}
		shell, err := restorer.openChannelShell(backup)
		if err != nil {
			t.Fatal("LND legacy shell construction failed")
		}
		if shell.Chan.FundingOutpoint != backup.FundingOutpoint ||
			shell.Chan.ChainHash != backup.ChainHash ||
			shell.Chan.ShortChannelID != backup.ShortChannelID ||
			int64(shell.Chan.Capacity) != expected.CapacitySats ||
			!shell.Chan.IsInitiator || len(shell.NodeAddrs) != len(backup.Addresses) ||
			shell.Chan.RevocationProducer == nil || shell.Chan.RevocationStore == nil {
			t.Fatal("LND legacy shell field mismatch")
		}
		if expected.SCBVersion == 0 && shell.Chan.ChanType != channeldb.SingleFunderBit ||
			expected.SCBVersion == 1 && shell.Chan.ChanType != channeldb.SingleFunderTweaklessBit {
			t.Fatal("LND shell channel type mismatch")
		}
		for name, desc := range map[string]keychain.KeyDescriptor{
			"local.multisig":        shell.Chan.LocalChanCfg.MultiSigKey,
			"local.revocation_base": shell.Chan.LocalChanCfg.RevocationBasePoint,
			"local.payment_base":    shell.Chan.LocalChanCfg.PaymentBasePoint,
			"local.delay_base":      shell.Chan.LocalChanCfg.DelayBasePoint,
			"local.htlc_base":       shell.Chan.LocalChanCfg.HtlcBasePoint,
		} {
			if desc.PubKey == nil ||
				fmt.Sprintf("family=%d,index=%d", desc.Family, desc.Index) != expected.KeyPaths[name] ||
				hex.EncodeToString(desc.PubKey.SerializeCompressed()) != expected.KeyPaths[name+"_pubkey"] {
				t.Fatal("LND shell local key mismatch")
			}
		}
		root, err := ring.DerivePrivKey(backup.ShaChainRootDesc)
		if err != nil {
			t.Fatal("legacy root derivation failed")
		}
		wantProducer := shachain.NewRevocationProducer(chainhash.Hash(root.Serialize()))
		want, err1 := wantProducer.AtIndex(0)
		got, err2 := shell.Chan.RevocationProducer.AtIndex(0)
		if err1 != nil || err2 != nil || !bytes.Equal(want[:], got[:]) {
			t.Fatal("LND shell revocation producer mismatch")
		}
		shells = append(shells, shell)
	}
	if err := os.Mkdir(filepath.Join(output, "db"), 0700); err != nil {
		t.Fatal("fresh private shell DB target unavailable")
	}
	openDB := func() (*channeldb.DB, error) {
		backend, err := kvdb.GetBoltBackend(&kvdb.BoltBackendConfig{
			DBPath: filepath.Join(output, "db"), DBFileName: "channel.db",
			NoFreelistSync: true, AutoCompact: false, DBTimeout: kvdb.DefaultDBTimeout,
		})
		if err != nil {
			return nil, err
		}
		return channeldb.CreateWithBackend(backend)
	}
	db, err := openDB()
	if err != nil {
		t.Fatal("fresh shell DB creation failed")
	}
	if err := db.ChannelStateDB().RestoreChannelShells(shells...); err != nil {
		t.Fatal("LND shell persistence failed")
	}
	if err := db.ChannelStateDB().RestoreChannelShells(shells...); err != nil {
		t.Fatal("LND shell idempotent restore failed")
	}
	if err := db.Close(); err != nil {
		t.Fatal("shell DB close failed")
	}
	db, err = openDB()
	if err != nil {
		t.Fatal("shell DB reopen failed")
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Error("reopened shell DB close failed")
		}
	}()
	channels, err := db.ChannelStateDB().FetchAllChannels()
	if err != nil || len(channels) != 2 {
		t.Fatal("reopened shell count mismatch")
	}
	activeChannels, err := db.ChannelStateDB().FetchAllOpenChannels()
	if err != nil || len(activeChannels) != 0 {
		t.Fatal("restored shells appeared as live open channels")
	}
	for _, shell := range shells {
		if !shell.Chan.IdentityPub.IsEqual(shells[0].Chan.IdentityPub) {
			t.Fatal("funded shells do not share the expected fixture peer")
		}
		found, err := db.ChannelStateDB().FetchChannel(shell.Chan.FundingOutpoint)
		if err != nil || !found.HasChanStatus(channeldb.ChanStatusRestored) ||
			found.ChanType != shell.Chan.ChanType ||
			found.ChainHash != shell.Chan.ChainHash ||
			found.ShortChannelID != shell.Chan.ShortChannelID ||
			found.Capacity != shell.Chan.Capacity ||
			!found.IdentityPub.IsEqual(shell.Chan.IdentityPub) ||
			!found.IsInitiator || found.RevocationProducer == nil ||
			found.RevocationStore == nil {
			t.Fatal("reopened LND shell mismatch")
		}
		for _, pair := range [][2]keychain.KeyDescriptor{
			{found.LocalChanCfg.MultiSigKey, shell.Chan.LocalChanCfg.MultiSigKey},
			{found.LocalChanCfg.RevocationBasePoint, shell.Chan.LocalChanCfg.RevocationBasePoint},
			{found.LocalChanCfg.PaymentBasePoint, shell.Chan.LocalChanCfg.PaymentBasePoint},
			{found.LocalChanCfg.DelayBasePoint, shell.Chan.LocalChanCfg.DelayBasePoint},
			{found.LocalChanCfg.HtlcBasePoint, shell.Chan.LocalChanCfg.HtlcBasePoint},
		} {
			if pair[0].KeyLocator != pair[1].KeyLocator ||
				pair[0].PubKey == nil || pair[1].PubKey == nil ||
				!pair[0].PubKey.IsEqual(pair[1].PubKey) {
				t.Fatal("persisted LND shell local key mismatch")
			}
		}
		want, err1 := shell.Chan.RevocationProducer.AtIndex(0)
		got, err2 := found.RevocationProducer.AtIndex(0)
		if err1 != nil || err2 != nil || !bytes.Equal(want[:], got[:]) {
			t.Fatal("persisted LND shell revocation producer mismatch")
		}
		_, err = found.UpdateCommitment(nil, nil)
		if !errors.Is(err, channeldb.ErrNoRestoredChannelMutation) {
			t.Fatal("restored channel allowed commitment mutation")
		}
		if err := found.AppendRemoteCommitChain(nil); !errors.Is(err, channeldb.ErrNoRestoredChannelMutation) {
			t.Fatal("restored channel allowed remote-chain mutation")
		}
		known, addrs, err := db.AddrsForNode(context.Background(), shell.Chan.IdentityPub)
		// LinkNode addresses belong to the peer, not each channel.
		// Existing syncNewChannel retains the first restored address
		// for this shared identity and does not merge later SCB addresses.
		firstPeerAddrs := shells[0].NodeAddrs
		if err != nil || !known || len(addrs) != len(firstPeerAddrs) ||
			(len(addrs) > 0 && addrs[0].String() != firstPeerAddrs[0].String()) {
			t.Fatal("restored peer address mismatch")
		}
	}
	after, err := legacyShellFileHash(originalDB)
	if err != nil || after != before {
		t.Fatal("funded donor DB changed during shell restore")
	}
	t.Log("two funded legacy SCBs produced persisted, guarded LND recovery shells")
}
