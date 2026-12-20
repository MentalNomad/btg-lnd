# Bitcoin Gold LND on private regtest

## BTG contributor and upstream credit

Edward Iskra ([MentalNomad](https://github.com/MentalNomad)) is the contributor of this Bitcoin Gold adaptation and source snapshot. GPT Astra performed substantial coding work on the BTG changes. The bulk of the code was forked from [Lightning Labs’ LND](https://github.com/lightningnetwork/lnd), whose authors retain credit for their work. Upstream copyright and licensing notices are retained; see [LICENSE](LICENSE). This snapshot was prepared on 2026-12-19 and is not an official upstream or Bitcoin Gold release.

This branch integrates [LND v0.21.8-beta](https://github.com/lightningnetwork/lnd/releases/tag/v0.21.8-beta)
(`59dd7908b33710b511c960d848ecb24c47916c3a`) with the BTG daemon at
`bc4e9d004554dc2a71795dc9c5b7a1022f56b555`. It is an unsigned development
candidate for disposable, Core-backed BTG regtest only. Use fresh directories
and synthetic data. Keep existing wallets, backups and funds away from it.

The candidate requires Bolt, SegWit v0 and static remote keys. It disables
automatic bootstrapping, anchors, Taproot channels, zero-conf channels and
remote signing.
Earlier channel and mixed-node runs used separately pinned binaries. All
Daybreak acceptance areas A1ΓÇôA9 remain open, including interrupted sweep
publication and safe restart. Tagged publication stays disabled in the
ordinary daemon.

## Build and check the candidate

Use Linux amd64 and Go 1.27.3. Arrange these **committed source exports**
as siblings. The parent programme has separate Git repositories for each.

| Directory | Source |
| --- | --- |
| `lnd/` | This review branch |
| `chain/` | BTG chain `3fc01650b99de1ff05cfab23d104760f640e4750` |
| `wallet/` | BTG wallet `77bddddab834a57425073e8f5ba190131aeb39b3` |

The local replacements in [go.mod](go.mod) select the BTG chain, wallet,
txauthor, wtxmgr and the in-tree SQL journal. The wallet export still needs
the 0.16-line sync and rejection changes from `245ce39ba343` and wtxmgr
block identity checks from `a4ace3b44809`. The module versions listed in
`require` alone cannot supply those changes. Recheck the integrated tuple
after the Go coordinator updates the replacements.

Start in `lnd/` with an empty private home, a verified module cache matching
[go.sum](go.sum) and only loopback available. Use a new output directory.
If your cache is empty, populate it first from the Go proxy with checksum
verification enabled. The offline commands below cannot acquire missing
modules.

```sh
export GOTOOLCHAIN=local GOENV=off GOWORK=off CGO_ENABLED=0
export GOPROXY=off GOSUMDB=off
go mod verify
export GOFLAGS="-mod=readonly -trimpath -buildvcs=false -p=4"
tags=signrpc,walletrpc,chainrpc,invoicesrpc,routerrpc
go build -tags="$tags" -o ../bin/ ./cmd/lnd ./cmd/lncli
../bin/lnd --version
../bin/lncli --version
go test -tags="$tags" -count=1 -timeout=20m -parallel=4 \
  ./sweep ./contractcourt ./coldinspect
checks='BTG|ForkID|SigningContext|BitcoinDigest|ChannelReadyBorkedChannel'
checks="$checks|RemoteNextRevocationOptional|PendingLocalEdge|ReincludedFunding"
checks="$checks|PendingChannelReestablishOnReconnect|ValidatePeerAlias"
checks="$checks|EdgeInfoFeatureRoundTrip|EdgePolicyOpaqueDataRoundTrip|LogUpdates"
checks="$checks|ReceiveRevocation|UnsignedAckedUpdates|ClampMaxCommitFeeRateAnchors"
go test -tags="$tags" -count=1 -timeout=20m -parallel=4 -run "$checks" \
  . ./cmd/commands ./input ./lnwallet ./lnwallet/btcwallet ./lnwallet/chanvalidate \
  ./channeldb ./funding ./peer ./graph ./graph/db
go test -tags=dev -count=1 -timeout=10m -parallel=4 \
  -run 'BTGFunding|ProcessRemoteAddsSparseAckFilterPreservesIndex|ForwardPacketsLinkQuitAfterCircuitCommit' \
  ./htlcswitch
go test -tags="$tags" -count=1 -timeout=10m -parallel=4 \
  -run '^Test(FeeUpdateRejectBelowFloor|ReceiveNewCommitmentSigningContext|HTLCValidationRejectsBitcoinDigest|RestoredBTGChannelContext)$' \
  ./lnwallet
```

## Check startup without a wallet

Use a private network namespace with only loopback up. Put the two binaries
and the programme's wallet-disabled BTG Core 0.21.3 `bgoldd` on `PATH`.
Run the following steps in the same fresh Bash subshell. Wait for Core to
finish loading before starting LND. The `bitcoin` and `bitcoind` flag names
are inherited from LND.
Always specify `--network=regtest` on `lncli`.

```sh
umask 077
HOME=$(mktemp -d) || exit 1
export HOME
mkdir "$HOME/core" "$HOME/node"
bgoldd -regtest -server -datadir="$HOME/core" -listen=0 -connect=0 \
  -dnsseed=0 -discover=0 -rpcbind=127.0.0.1 -rpcallowip=127.0.0.1 -rpcport=18443 \
  >"$HOME/core.log" 2>&1 &
corepid=$!
```

Once Core logs `Done loading` and creates its regtest cookie, run the following.

```sh
lnd --lnddir="$HOME/node" --bitcoin.regtest --bitcoin.node=bitcoind \
  --bitcoind.rpchost=127.0.0.1:18443 --bitcoind.rpccookie="$HOME/core/regtest/.cookie" \
  --bitcoind.rpcpolling --rpclisten=127.0.0.1:10009 --norest --nolisten \
  --nobootstrap --protocol.no-anchors --protocol.no-script-enforced-lease \
  --protocol.no-any-segwit >"$HOME/lnd.log" 2>&1 &
lndpid=$!
```

After gRPC starts, run the query below. If it returns `WAITING_TO_START`,
repeat the query until the database has opened and the state is
`NON_EXISTING`. This checks the pre-wallet RPC path only. It leaves chain
sync, funding, signatures, channel settlement and recovery untested.

```sh
lncli --network=regtest --lnddir="$HOME/node" --rpcserver=127.0.0.1:10009 state
```

Stop both processes. An interrupt while LND is waiting for wallet creation
returns [a shutdown error](config_builder.go), so [the CLI entry point](cmd/lnd/main.go)
exits with status 1. Check the shutdown log as well as the codes. An earlier
failure can also exit with status 1.

```sh
kill -INT "$lndpid"
lnd_rc=0
wait "$lndpid" || lnd_rc=$?
kill -TERM "$corepid"
core_rc=0
wait "$corepid" || core_rc=$?
echo "LND exit $lnd_rc, Core exit $core_rc"
test "$core_rc" -eq 0
test "$lnd_rc" -eq 1
grep -q 'Waiting for wallet encryption password' "$HOME/lnd.log"
grep -q 'Shutdown complete' "$HOME/lnd.log"
tail -n 1 "$HOME/lnd.log" | grep -q 'shutting down$'
test ! -e "$HOME/core/regtest/.cookie"
test -z "$(find "$HOME/node" -name wallet.db -print -quit)"
```

## Upstream Bitcoin documentation

The original LND README follows for reference. Its network, installation,
backend, BOLT and mainnet statements describe upstream Bitcoin LND.
Use the BTG instructions above for this checkout.

---

## Lightning Network Daemon

[![Release build](https://github.com/lightningnetwork/lnd/actions/workflows/release.yaml/badge.svg)](https://github.com/lightningnetwork/lnd/actions/workflows/release.yaml)
[![MIT licensed](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/lightningnetwork/lnd/blob/master/LICENSE)
[![Irc](https://img.shields.io/badge/chat-on%20libera-brightgreen.svg)](https://web.libera.chat/#lnd)
[![Godoc](https://godoc.org/github.com/lightningnetwork/lnd?status.svg)](https://godoc.org/github.com/lightningnetwork/lnd)
[![Go Report Card](https://goreportcard.com/badge/github.com/lightningnetwork/lnd)](https://goreportcard.com/report/github.com/lightningnetwork/lnd)

<img src="logo.png">

The Lightning Network Daemon (`lnd`) - is a complete implementation of a
[Lightning Network](https://lightning.network) node.  `lnd` has several pluggable back-end
chain services including [`btcd`](https://github.com/btcsuite/btcd) (a
full-node), [`bitcoind`](https://github.com/bitcoin/bitcoin), and
[`neutrino`](https://github.com/lightninglabs/neutrino) (a new experimental light client). The project's codebase uses the
[btcsuite](https://github.com/btcsuite/) set of Bitcoin libraries, and also
exports a large set of isolated re-usable Lightning Network related libraries
within it.  In the current state `lnd` is capable of:
* Creating channels.
* Closing channels.
* Completely managing all channel states (including the exceptional ones!).
* Maintaining a fully authenticated+validated channel graph.
* Performing path finding within the network, passively forwarding incoming payments.
* Sending outgoing [onion-encrypted payments](https://github.com/lightningnetwork/lightning-onion)
through the network.
* Updating advertised fee schedules.
* Automatic channel management ([`autopilot`](https://github.com/lightningnetwork/lnd/tree/master/autopilot)).

## Lightning Network Specification Compliance
`lnd` _fully_ conforms to the [Lightning Network specification
(BOLTs)](https://github.com/lightningnetwork/lightning-rfc). BOLT stands for:
Basis of Lightning Technology. The specifications are currently being drafted
by several groups of implementers based around the world including the
developers of `lnd`. The set of specification documents as well as our
implementation of the specification are still a work-in-progress. With that
said, the current status of `lnd`'s BOLT compliance is:

  - [X] BOLT 1: Base Protocol
  - [X] BOLT 2: Peer Protocol for Channel Management
  - [X] BOLT 3: Bitcoin Transaction and Script Formats
  - [X] BOLT 4: Onion Routing Protocol
  - [X] BOLT 5: Recommendations for On-chain Transaction Handling
  - [X] BOLT 7: P2P Node and Channel Discovery
  - [X] BOLT 8: Encrypted and Authenticated Transport
  - [X] BOLT 9: Assigned Feature Flags
  - [X] BOLT 10: DNS Bootstrap and Assisted Node Location
  - [X] BOLT 11: Invoice Protocol for Lightning Payments

## Developer Resources

The daemon has been designed to be as developer friendly as possible in order
to facilitate application development on top of `lnd`. Two primary RPC
interfaces are exported: an HTTP REST API, and a [gRPC](https://grpc.io/)
service. The exported APIs are not yet stable, so be warned: they may change
drastically in the near future.

An automatically generated set of documentation for the RPC APIs can be found
at [api.lightning.community](https://api.lightning.community). A set of developer
resources including guides, articles, example applications and community resources can be found at:
[docs.lightning.engineering](https://docs.lightning.engineering).

Finally, we also have an active
[Slack](https://lightning.engineering/slack.html) where protocol developers, application developers, testers and users gather to
discuss various aspects of `lnd` and also Lightning in general.

First-time contributors are [highly encouraged to start with code review
first](docs/review.md), before creating their own Pull Requests.

## Installation
  In order to build from source, please see [the installation
  instructions](docs/INSTALL.md).

## Docker
  To run lnd from Docker, please see the main [Docker instructions](docs/DOCKER.md)

## IRC
  * irc.libera.chat
  * channel #lnd
  * [webchat](https://web.libera.chat/#lnd)

## Safety

When operating a mainnet `lnd` node, please refer to our [operational safety
guidelines](docs/safety.md). It is important to note that `lnd` is still
**beta** software and that ignoring these operational guidelines can lead to
loss of funds.

## Security

The developers of `lnd` take security _very_ seriously. The disclosure of
security vulnerabilities helps us secure the health of `lnd`, privacy of our
users, and also the health of the Lightning Network as a whole.  If you find
any issues regarding security or privacy, please disclose the information
responsibly by sending an email to security at lightning dot engineering,
preferably encrypted using our designated PGP key
(`91FE464CD75101DA6B6BAB60555C6465E5BCB3AF`) which can be found
[here](https://gist.githubusercontent.com/Roasbeef/6fb5b52886183239e4aa558f83d085d3/raw/1ecb328bbcf36f76ead67f08008f8db1da07e60e/security@lightning.engineering).

## Further reading
* [Step-by-step send payment guide with docker](https://github.com/lightningnetwork/lnd/tree/master/docker)
* [Contribution guide](https://github.com/lightningnetwork/lnd/blob/master/docs/code_contribution_guidelines.md)

## Backup scope

Code snapshot of reviewed revision 47252148bb4bcc9648301882111b21cbaae6e6c6. This export deliberately omits workflow definitions, internal review records, private deployment settings, runtime data and some synthetic secret-bearing fixtures. Original source lineage stays in the authoritative development checkout; this supplemental root commit is for reconstruction, not for merging as upstream history. Candidate qualification is not production readiness.
