//go:build !linux

package commands

import (
	"fmt"
	"os"
	"path/filepath"
)

func reservePrivateAdminMacFile(name string) (*os.File, error) {
	return os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
}

// Other platforms retain the previous checked profile behavior. The initial
// candidate's qualified server target is Linux; these builds remain unqualified.
func readPrivateProfileFile(name string) ([]byte, error) {
	return readCandidateInputFile(name, true, fmt.Errorf(
		"BTG candidate policy: CLI profile file "+
			"must be a private regular file",
	))
}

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

	info, err := os.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() ||
		(private && info.Mode().Perm()&0077 != 0) ||
		(!private && info.Mode().Perm()&0022 != 0) {

		return nil, policyError
	}
	return os.ReadFile(name)
}

func writePrivateCredentialFilePlatform(name string, content []byte) error {
	dir := filepath.Dir(name)
	temp, err := os.CreateTemp(dir, "."+filepath.Base(name)+".tmp-")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	if err := temp.Chmod(0600); err != nil {
		_ = temp.Close()
		return err
	}
	if _, err := temp.Write(content); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(temp.Name(), name)
}
