package commands

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/btcsuite/btcd/btcutil"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli"
)

func TestBTGProfileAddMacaroonRejectsBitcoinLNDPath(t *testing.T) {
	profilePath := filepath.Join(t.TempDir(), "profiles.json")
	previousPath := defaultProfileFile
	defaultProfileFile = profilePath
	t.Cleanup(func() { defaultProfileFile = previousPath })

	profile := &profileFile{
		Default: "synthetic",
		Profiles: []*profileEntry{{
			Name:      "synthetic",
			Macaroons: &macaroonJar{},
		}},
	}
	require.NoError(t, saveProfileFile(profilePath, profile))
	before, err := os.ReadFile(profilePath)
	require.NoError(t, err)

	bitcoinDir := btcutil.AppDataDir("lnd", false)
	bitcoinMac := filepath.Join(
		bitcoinDir, "btg-candidate-test-"+filepath.Base(t.TempDir()),
		"nonexistent.macaroon",
	)
	_, err = os.Lstat(bitcoinMac)
	require.True(t, errors.Is(err, os.ErrNotExist))
	app := cli.NewApp()
	app.Flags = []cli.Flag{cli.StringFlag{Name: "macaroonpath"}}
	app.Commands = []cli.Command{profileAddMacaroonCommand}
	err = app.Run([]string{
		"lncli", "--macaroonpath=" + bitcoinMac,
		"addmacaroon", "new",
	})
	require.ErrorContains(t, err, "BTG candidate policy:")
	after, err := os.ReadFile(profilePath)
	require.NoError(t, err)
	require.Equal(t, before, after)
}

func TestBTGAdminMacaroonStoreIsPrivateAndExclusive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.macaroon")
	app := cli.NewApp()
	app.Flags = []cli.Flag{cli.StringFlag{Name: saveToFlag.Name}}
	app.Action = func(ctx *cli.Context) error {
		reserved, err := reserveAdminMacFile(ctx)
		if err != nil {
			return err
		}
		defer reserved.Close()
		return storeOrPrintAdminMac(
			ctx, []byte("synthetic-macaroon"), reserved,
		)
	}
	argv := []string{"lncli", "--save_to=" + path}
	require.NoError(t, app.Run(argv))
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0600), info.Mode().Perm())
	before, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, []byte("synthetic-macaroon"), before)
	require.Error(t, app.Run(argv))
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, before, after)
}

func TestBTGAdminMacaroonRejectsEmptyResponse(t *testing.T) {
	app := cli.NewApp()
	app.Action = func(ctx *cli.Context) error {
		return storeOrPrintAdminMac(ctx, nil, nil)
	}
	require.ErrorContains(t, app.Run([]string{"lncli"}),
		"stateless RPC returned no admin macaroon")
}

func TestBTGAdminMacaroonStoreReportsPostRPCWriteFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.macaroon")
	require.NoError(t, os.WriteFile(path, nil, 0600))
	app := cli.NewApp()
	app.Flags = []cli.Flag{cli.StringFlag{Name: saveToFlag.Name}}
	app.Action = func(ctx *cli.Context) error {
		// A read-only descriptor models a disk write failure after the RPC.
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		defer file.Close()
		return storeOrPrintAdminMac(ctx,
			[]byte("synthetic-macaroon"), file)
	}
	err := app.Run([]string{"lncli", "--save_to=" + path})
	require.ErrorContains(t, err,
		"stateless wallet RPC succeeded; admin macaroon not safely saved")
	require.NotContains(t, err.Error(), "synthetic-macaroon")
	content, readErr := os.ReadFile(path)
	require.NoError(t, readErr)
	require.Empty(t, content)
}

func TestBTGAdminMacaroonStoreDetectsReplacedPath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "admin.macaroon")
	moved := filepath.Join(dir, "reserved.macaroon")
	app := cli.NewApp()
	app.Flags = []cli.Flag{cli.StringFlag{Name: saveToFlag.Name}}
	app.Action = func(ctx *cli.Context) error {
		file, err := reserveAdminMacFile(ctx)
		if err != nil {
			return err
		}
		defer file.Close()
		if err := os.Rename(path, moved); err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte("replacement"), 0600); err != nil {
			return err
		}
		return storeOrPrintAdminMac(ctx,
			[]byte("synthetic-macaroon"), file)
	}
	err := app.Run([]string{"lncli", "--save_to=" + path})
	require.ErrorContains(t, err,
		"stateless wallet RPC succeeded; admin macaroon not safely saved")
	require.ErrorContains(t, err, "reserved output path changed")
	current, readErr := os.ReadFile(path)
	require.NoError(t, readErr)
	require.Equal(t, []byte("replacement"), current)
	reserved, readErr := os.ReadFile(moved)
	require.NoError(t, readErr)
	require.Equal(t, []byte("synthetic-macaroon"), reserved)
}

func TestBTGProfileStoreReplacesPublicFilePrivately(t *testing.T) {
	path := filepath.Join(t.TempDir(), "profiles.json")
	require.NoError(t, os.WriteFile(path, []byte("old"), 0600))
	require.NoError(t, os.Chmod(path, 0644))
	_, err := loadProfileFile(path)
	require.ErrorContains(t, err, "private regular file")

	profile := &profileFile{Profiles: []*profileEntry{{
		Name: "synthetic",
	}}}
	require.NoError(t, saveProfileFile(path, profile))
	info, err := os.Lstat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0600), info.Mode().Perm())
	require.True(t, info.Mode().IsRegular())
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Contains(t, string(content), "synthetic")
}

func TestBTGPrivateCredentialWriteDoesNotFollowSymlink(t *testing.T) {
	dir := t.TempDir()
	sentinel := filepath.Join(dir, "sentinel")
	require.NoError(t, os.WriteFile(
		sentinel, []byte("unchanged"), 0600,
	))
	output := filepath.Join(dir, "macaroon")
	if err := os.Symlink(sentinel, output); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	_, err := loadProfileFile(output)
	require.ErrorContains(t, err, "private regular file")

	require.NoError(t, writePrivateCredentialFile(
		output, []byte("synthetic-macaroon"),
	))
	unchanged, err := os.ReadFile(sentinel)
	require.NoError(t, err)
	require.Equal(t, []byte("unchanged"), unchanged)
	info, err := os.Lstat(output)
	require.NoError(t, err)
	require.True(t, info.Mode().IsRegular())
	require.Equal(t, os.FileMode(0600), info.Mode().Perm())
	stored, err := os.ReadFile(output)
	require.NoError(t, err)
	require.Equal(t, []byte("synthetic-macaroon"), stored)
}

func TestBTGProfileStoreRejectsBitcoinLncliPath(t *testing.T) {
	bitcoinProfile := filepath.Join(
		btcutil.AppDataDir("lncli", false),
		"btg-candidate-test-"+filepath.Base(t.TempDir()),
		"profiles.json",
	)
	_, err := os.Lstat(bitcoinProfile)
	require.True(t, errors.Is(err, os.ErrNotExist))
	_, err = loadProfileFile(bitcoinProfile)
	require.ErrorContains(t, err, "BTG candidate policy:")
	require.ErrorContains(t, saveProfileFile(
		bitcoinProfile, &profileFile{},
	), "BTG candidate policy:")
}

func TestBTGBackupAndMacaroonOutputRejectBitcoinCorePath(t *testing.T) {
	bitcoinOutput := filepath.Join(
		btcutil.AppDataDir("bitcoin", false),
		"btg-candidate-test-"+filepath.Base(t.TempDir()),
		"nonexistent-output",
	)
	_, err := os.Lstat(bitcoinOutput)
	require.True(t, errors.Is(err, os.ErrNotExist))

	app := cli.NewApp()
	app.Commands = []cli.Command{{
		Name:   exportChanBackupCommand.Name,
		Flags:  exportChanBackupCommand.Flags,
		Action: exportChanBackup,
	}, {
		Name:   verifyChanBackupCommand.Name,
		Flags:  verifyChanBackupCommand.Flags,
		Action: verifyChanBackup,
	}, {
		Name:   restoreChanBackupCommand.Name,
		Flags:  restoreChanBackupCommand.Flags,
		Action: restoreChanBackup,
	}, {
		Name:   bakeMacaroonCommand.Name,
		Flags:  bakeMacaroonCommand.Flags,
		Action: bakeMacaroon,
	}}
	err = app.Run([]string{
		"lncli", "exportchanbackup", "--all",
		"--output_file=" + bitcoinOutput,
	})
	require.ErrorContains(t, err, "BTG candidate policy:")
	err = app.Run([]string{
		"lncli", "bakemacaroon", "--save_to=" + bitcoinOutput,
		"info:read",
	})
	require.ErrorContains(t, err, "BTG candidate policy:")
	for _, command := range []string{
		"verifychanbackup", "restorechanbackup",
	} {
		err = app.Run([]string{
			"lncli", command, "--single_file=" + bitcoinOutput,
		})
		require.ErrorContains(t, err, "BTG candidate policy:")
	}
	_, err = os.Lstat(bitcoinOutput)
	require.True(t, errors.Is(err, os.ErrNotExist))
}
