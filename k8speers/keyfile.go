package k8speers

import (
	"fmt"
	"os"
	"strings"

	"github.com/tmc/go-iroh/key"
)

// ReadKeyFile reads a secret key in hex or base32 form from path, typically a
// Kubernetes Secret mounted as a file. It refuses a file that other users can
// read or write: mount the Secret with defaultMode 0400, or 0440 with fsGroup.
func ReadKeyFile(path string) (key.SecretKey, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return key.SecretKey{}, fmt.Errorf("read key file: %w", err)
	}
	if fi.Mode().Perm()&0o007 != 0 {
		return key.SecretKey{}, fmt.Errorf("read key file: %s is accessible to other users (mode %v)", path, fi.Mode().Perm())
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return key.SecretKey{}, fmt.Errorf("read key file: %w", err)
	}
	sk, err := key.ParseSecretKey(strings.TrimSpace(string(b)))
	if err != nil {
		return key.SecretKey{}, fmt.Errorf("read key file %s: %w", path, err)
	}
	return sk, nil
}
