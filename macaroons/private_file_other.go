//go:build !linux

package macaroons

import (
	"fmt"
	"os"
	"runtime"
)

// Other platforms are compile targets only for the initial BTG candidate.
// Their filesystem permission and rename semantics remain unqualified.
func EnsurePrivateFile(name string, bake func() ([]byte, error)) error {
	info, err := os.Lstat(name)
	if err == nil {
		if !info.Mode().IsRegular() ||
			(runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0) {

			return fmt.Errorf("BTG candidate policy: existing macaroon must " +
				"be an owner-only regular file")
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return err
	}
	content, err := bake()
	if err != nil {
		return err
	}
	if len(content) == 0 {
		return fmt.Errorf("BTG candidate policy: empty macaroon output")
	}
	file, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer file.Close()
	if _, err := file.Write(content); err != nil {
		return err
	}
	return file.Sync()
}
