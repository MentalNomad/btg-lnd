package commands

// writePrivateCredentialFile replaces a CLI credential file without exposing
// the new bytes through the old file's mode or an existing destination symlink.
// The Linux implementation also pins a symlink-free parent directory handle
// through the rename and syncs that directory before reporting success.
func writePrivateCredentialFile(name string, content []byte) error {
	return writePrivateCredentialFilePlatform(name, content)
}
