//go:build darwin

package directpath

import "github.com/tmc/macgo"

// StartMacApp gives a directpath command a stable macOS application identity.
// It declares Local Network use before the command opens discovery or transport
// sockets. On a first launch macgo creates and relaunches through a signed app
// bundle; development mode preserves that identity across rebuilt binaries.
func StartMacApp(name, bundleID string) error {
	cfg := macgo.NewConfig().
		WithAppName(name).
		WithBundleID(bundleID).
		WithLocalNetworkUsage("Discovers and connects to direct-path peers on the local network.").
		WithDevMode().
		WithAdHocSign()
	return macgo.Start(cfg)
}
