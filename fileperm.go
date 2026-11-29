package oauth

import "os"

// deuda-tecnica: on Windows, Chmod only sets the read-only flag. The
// original code applied a private ACL there. Add an ACL helper if a
// Windows host needs strict privacy for the state file.
func ensurePrivateDir(path string) error {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	return os.Chmod(path, 0o700)
}

func restrictPrivateFile(path string) error {
	return os.Chmod(path, 0o600)
}
