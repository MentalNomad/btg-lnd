//go:build linux

package commands

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/urfave/cli"
	"golang.org/x/sys/unix"
)

func TestBTGPrivateCredentialRejectsParentSymlink(t *testing.T) {
	root := t.TempDir()
	realDir := filepath.Join(root, "real")
	require.NoError(t, os.Mkdir(realDir, 0700))
	alias := filepath.Join(root, "alias")
	require.NoError(t, os.Symlink(realDir, alias))

	output := filepath.Join(alias, "admin.macaroon")
	require.Error(t, writePrivateCredentialFile(
		output, []byte("synthetic-macaroon"),
	))
	_, err := reservePrivateAdminMacFile(output)
	require.ErrorContains(t, err,
		"admin macaroon output parent must not contain symlinks")
	_, err = os.Lstat(filepath.Join(realDir, "admin.macaroon"))
	require.ErrorIs(t, err, os.ErrNotExist)

	profilePath := filepath.Join(realDir, "profiles.json")
	require.NoError(t, os.WriteFile(profilePath,
		[]byte(`{"profiles":[]}`), 0600))
	_, err = loadProfileFile(filepath.Join(alias, "profiles.json"))
	require.ErrorContains(t, err, "private regular file")
}

func TestBTGProfileRejectsHardlinkAlias(t *testing.T) {
	root := t.TempDir()
	profilePath := filepath.Join(root, "profiles.json")
	require.NoError(t, os.WriteFile(profilePath,
		[]byte(`{"profiles":[]}`), 0600))
	alias := filepath.Join(root, "alias.json")
	require.NoError(t, os.Link(profilePath, alias))
	_, err := loadProfileFile(alias)
	require.ErrorContains(t, err, "private regular file")
}

func TestBTGMacaroonInputRejectsLinkedPaths(t *testing.T) {
	root := t.TempDir()
	realDir := filepath.Join(root, "real")
	require.NoError(t, os.Mkdir(realDir, 0700))
	macPath := filepath.Join(realDir, "admin.macaroon")
	require.NoError(t, os.WriteFile(macPath,
		[]byte("synthetic-macaroon"), 0600))
	aliasDir := filepath.Join(root, "alias")
	require.NoError(t, os.Symlink(realDir, aliasDir))
	hardlink := filepath.Join(root, "hardlink.macaroon")
	require.NoError(t, os.Link(macPath, hardlink))

	app := cli.NewApp()
	app.Commands = []cli.Command{{
		Name:   "printmacaroon",
		Flags:  printMacaroonCommand.Flags,
		Action: printMacaroon,
	}}
	for _, input := range []string{
		filepath.Join(aliasDir, "admin.macaroon"), hardlink,
	} {
		err := app.Run([]string{
			"lncli", "printmacaroon", "--macaroon_file=" + input,
		})
		require.ErrorContains(t, err,
			"credential input must be a private regular file")
	}
}

func TestBTGCertificateInputAllowsPublicModeButRejectsLinks(t *testing.T) {
	root := t.TempDir()
	cert := filepath.Join(root, "tls.cert")
	require.NoError(t, os.WriteFile(cert, []byte("synthetic-cert"), 0644))
	content, err := readPublicCertificateFile(cert)
	require.NoError(t, err)
	require.Equal(t, []byte("synthetic-cert"), content)

	alias := filepath.Join(root, "alias.cert")
	require.NoError(t, os.Symlink(cert, alias))
	_, err = readPublicCertificateFile(alias)
	require.ErrorContains(t, err, "regular file without links")

	hardlink := filepath.Join(root, "hardlink.cert")
	require.NoError(t, os.Link(cert, hardlink))
	_, err = readPublicCertificateFile(cert)
	require.ErrorContains(t, err, "regular file without links")
	require.NoError(t, os.Remove(hardlink))
	require.NoError(t, os.Chmod(cert, 0666))
	_, err = readPublicCertificateFile(cert)
	require.ErrorContains(t, err, "regular file without links")
}

func TestBTGCredentialInputRejectsFIFOWithoutBlocking(t *testing.T) {
	pipe := filepath.Join(t.TempDir(), "input.pipe")
	require.NoError(t, unix.Mkfifo(pipe, 0600))
	_, err := readPrivateCredentialFile(pipe)
	require.ErrorContains(t, err,
		"credential input must be a private regular file")
}
