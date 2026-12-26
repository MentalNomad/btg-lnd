//go:build linux

package commands

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func privateProfileFileError() error {
	return fmt.Errorf("BTG candidate policy: CLI profile file " +
		"must be a private regular file")
}

// readPrivateProfileFile binds the checked mode and the read to one open file.
// A symlink in any path component fails before a credential can be read.
func readPrivateProfileFile(name string) ([]byte, error) {
	return readCandidateInputFile(name, true, privateProfileFileError())
}

// reservePrivateAdminMacFile binds creation to a symlink-free parent and
// rejects parent symlink traversal before the stateless wallet RPC starts.
func reservePrivateAdminMacFile(name string) (*os.File, error) {
	path, err := filepath.Abs(name)
	if err != nil {
		return nil, err
	}
	dirFD, err := unix.Openat2(unix.AT_FDCWD, filepath.Dir(path),
		&unix.OpenHow{
			Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
			Resolve: unix.RESOLVE_NO_SYMLINKS,
		})
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, fmt.Errorf("BTG candidate policy: admin macaroon "+
				"output parent must not contain symlinks: %w", err)
		}
		return nil, err
	}
	defer unix.Close(dirFD)

	fd, err := unix.Openat(dirFD, filepath.Base(path),
		unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|
			unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

// readPrivateCredentialFile applies the same descriptor-bound policy to
// imported macaroons. A certificate is public, but still needs a regular,
// unlinked file identity when imported into a BTG profile.
func readPrivateCredentialFile(name string) ([]byte, error) {
	return readCandidateInputFile(name, true, fmt.Errorf(
		"BTG candidate policy: credential input must be a private "+
			"regular file",
	))
}

func readPublicCertificateFile(name string) ([]byte, error) {
	return readCandidateInputFile(name, false, fmt.Errorf(
		"BTG candidate policy: TLS certificate input must be a "+
			"regular file without links or public write access",
	))
}

func readCandidateInputFile(name string, private bool,
	policyError error) ([]byte, error) {

	path, err := filepath.Abs(name)
	if err != nil {
		return nil, err
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_NONBLOCK | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, os.ErrNotExist
		}
		if errors.Is(err, unix.ELOOP) {
			return nil, policyError
		}
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return nil, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Nlink != 1 ||
		(private && stat.Mode&0077 != 0) ||
		(!private && stat.Mode&0022 != 0) {

		return nil, policyError
	}
	return io.ReadAll(f)
}

// writePrivateCredentialFilePlatform holds one symlink-free directory handle
// from temporary creation through rename and durability sync. The leaf name
// may itself be a symlink: rename replaces that directory entry, not its target.
func writePrivateCredentialFilePlatform(name string, content []byte) error {
	path, err := filepath.Abs(name)
	if err != nil {
		return err
	}
	base := filepath.Base(path)
	if base == "." || base == string(filepath.Separator) {
		return os.ErrInvalid
	}
	dirFD, err := unix.Openat2(unix.AT_FDCWD, filepath.Dir(path),
		&unix.OpenHow{
			Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
			Resolve: unix.RESOLVE_NO_SYMLINKS,
		})
	if err != nil {
		return err
	}
	defer unix.Close(dirFD)

	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	tempName := "." + base + ".tmp-" + hex.EncodeToString(nonce[:])
	fd, err := unix.Openat(dirFD, tempName,
		unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|
			unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	defer unix.Unlinkat(dirFD, tempName, 0)
	f := os.NewFile(uintptr(fd), tempName)
	closed := false
	defer func() {
		if !closed {
			_ = f.Close()
		}
	}()
	if _, err := f.Write(content); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	closed = true
	if err := unix.Renameat(dirFD, tempName, dirFD, base); err != nil {
		return err
	}
	return unix.Fsync(dirFD)
}
