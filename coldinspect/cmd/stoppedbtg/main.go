// stoppedbtg is an opt-in, read-only diagnostic for stopped synthetic BTG
// regtest database files. It never prints signed transactions or identities.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/btcsuite/btcd/chaincfg"
	"github.com/lightningnetwork/lnd/coldinspect"
)

func main() {
	flags := flag.NewFlagSet("stoppedbtg", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	channelPath := flags.String("channel-db", "", "stopped channel.db path")
	walletPath := flags.String("wallet-db", "", "stopped wallet.db path")
	if err := flags.Parse(os.Args[1:]); err != nil ||
		*channelPath == "" || *walletPath == "" || flags.NArg() != 0 {

		fmt.Fprintln(os.Stderr, "usage: stoppedbtg -channel-db <path> -wallet-db <path>")
		os.Exit(2)
	}

	params := &chaincfg.BTGRegressionNetParams
	evidence, err := coldinspect.SnapshotStoppedBoltFiles(
		*channelPath, *walletPath, params.GenesisHash, params,
	)
	if err != nil {
		fmt.Fprintln(os.Stderr, "inspection failed; clearance=false")
		os.Exit(1)
	}

	var matches, markedInputs int
	for _, relation := range evidence.Relations {
		if relation.JournalPresent {
			matches++
		}
		markedInputs += len(relation.MarkedInputs)
	}
	fmt.Printf("inspected; clearance=false offers=%d intents=%d "+
		"wallet_unmined=%d exact_matches=%d journal_only=%d "+
		"marked_wallet_inputs=%d\n", len(evidence.Channel.Offers),
		len(evidence.Channel.Intents), len(evidence.Wallet), matches,
		len(evidence.JournalOnly), markedInputs)
}
