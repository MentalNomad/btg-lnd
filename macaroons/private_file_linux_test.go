//go:build linux

package macaroons

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestBTGMacaroonPrivateCreationAndExistingReuse(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "admin.macaroon")
	calls := 0
	bake := func() ([]byte, error) {
		calls++
		return []byte("synthetic-private-macaroon"), nil
	}
	require.NoError(t, EnsurePrivateFile(path, bake))
	require.NoError(t, EnsurePrivateFile(path, bake))
	require.Equal(t, 1, calls)
	info, err := os.Lstat(path)
	require.NoError(t, err)
	require.True(t, info.Mode().IsRegular())
	require.Equal(t, os.FileMode(0600), info.Mode().Perm())
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, []byte("synthetic-private-macaroon"), content)
	temps, err := filepath.Glob(filepath.Join(root, ".admin.macaroon.tmp-*"))
	require.NoError(t, err)
	require.Empty(t, temps)
}

func TestBTGMacaroonExistingPublicAndLinkedFilesFailClosed(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "admin.macaroon")
	require.NoError(t, os.WriteFile(path, []byte("existing"), 0600))
	called := false
	bake := func() ([]byte, error) {
		called = true
		return []byte("replacement"), nil
	}
	require.NoError(t, os.Chmod(path, 0640))
	require.ErrorContains(t, EnsurePrivateFile(path, bake),
		"owner-only regular file")
	require.NoError(t, os.Chmod(path, 0644))
	require.ErrorContains(t, EnsurePrivateFile(path, bake),
		"owner-only regular file")
	require.NoError(t, os.Chmod(path, 0600))
	hardlink := filepath.Join(root, "alias.macaroon")
	require.NoError(t, os.Link(path, hardlink))
	require.ErrorContains(t, EnsurePrivateFile(path, bake),
		"owner-only regular file")
	require.NoError(t, os.Remove(hardlink))
	require.NoError(t, os.Remove(path))
	sentinel := filepath.Join(root, "sentinel")
	require.NoError(t, os.WriteFile(sentinel, []byte("unchanged"), 0600))
	require.NoError(t, os.Symlink(sentinel, path))
	require.ErrorContains(t, EnsurePrivateFile(path, bake),
		"owner-only regular file")
	require.False(t, called)
	content, err := os.ReadFile(sentinel)
	require.NoError(t, err)
	require.Equal(t, []byte("unchanged"), content)
}

func TestBTGMacaroonParentSymlinkAndFIFOReject(t *testing.T) {
	root := t.TempDir()
	realDir := filepath.Join(root, "real")
	require.NoError(t, os.Mkdir(realDir, 0700))
	alias := filepath.Join(root, "alias")
	require.NoError(t, os.Symlink(realDir, alias))
	path := filepath.Join(alias, "admin.macaroon")
	require.Error(t, EnsurePrivateFile(path, func() ([]byte, error) {
		return []byte("synthetic"), nil
	}))
	_, err := os.Lstat(filepath.Join(realDir, "admin.macaroon"))
	require.ErrorIs(t, err, os.ErrNotExist)
	pipe := filepath.Join(realDir, "admin.macaroon")
	require.NoError(t, unix.Mkfifo(pipe, 0600))
	require.ErrorContains(t, EnsurePrivateFile(pipe, func() ([]byte, error) {
		return []byte("synthetic"), nil
	}), "owner-only regular file")
}

func TestBTGMacaroonConcurrentEntryNeverReplaced(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "admin.macaroon")
	err := EnsurePrivateFile(path, func() ([]byte, error) {
		require.NoError(t, os.WriteFile(path,
			[]byte("competing-entry"), 0600))
		return []byte("synthetic-secret"), nil
	})
	require.Error(t, err)
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, []byte("competing-entry"), content)
	temps, err := filepath.Glob(filepath.Join(root, ".admin.macaroon.tmp-*"))
	require.NoError(t, err)
	require.Empty(t, temps)
}
