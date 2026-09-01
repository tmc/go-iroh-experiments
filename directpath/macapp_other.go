//go:build !darwin

package directpath

// StartMacApp is a no-op outside macOS.
func StartMacApp(name, bundleID string) error { return nil }
