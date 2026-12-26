//go:build linux

package macaroons

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func privateMacaroonFileError() error {
	return fmt.Errorf("BTG candidate policy: existing macaroon must be " +
		"an owner-only regular file")
}

// EnsurePrivateFile keeps the parent directory bound from inspection through
// no-replace publication. Existing files are accepted only if they are safe
// for the qualified Linux owner-only credential profile. The baker is not
// called when a valid file already exists.
func EnsurePrivateFile(name string, bake func() ([]byte, error)) error {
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

	fd, err := unix.Openat(dirFD, base,
		unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	switch {
	case err == nil:
		var stat unix.Stat_t
		checkErr := unix.Fstat(fd, &stat)
		closeErr := unix.Close(fd)
		if checkErr != nil {
			return checkErr
		}
		if closeErr != nil {
			return closeErr
		}
		if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Nlink != 1 ||
			stat.Uid != uint32(unix.Geteuid()) ||
			stat.Mode&0077 != 0 || stat.Mode&0400 == 0 {

			return privateMacaroonFileError()
		}
		return nil

	case errors.Is(err, unix.ELOOP):
		return privateMacaroonFileError()

	case !errors.Is(err, unix.ENOENT):
		return err
	}

	content, err := bake()
	if err != nil {
		return err
	}
	if len(content) == 0 {
		return fmt.Errorf("BTG candidate policy: empty macaroon output")
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	tempName := "." + base + ".tmp-" + hex.EncodeToString(nonce[:])
	tempFD, err := unix.Openat(dirFD, tempName,
		unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|
			unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	defer unix.Unlinkat(dirFD, tempName, 0)
	temp := os.NewFile(uintptr(tempFD), tempName)
	closed := false
	defer func() {
		if !closed {
			_ = temp.Close()
		}
	}()
	if _, err := temp.Write(content); err != nil {
		return err
	}
	if err := temp.Sync(); err != nil {
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	closed = true
	if err := unix.Renameat2(dirFD, tempName, dirFD, base,
		unix.RENAME_NOREPLACE); err != nil {

		return err
	}
	return unix.Fsync(dirFD)
}
