//go:build !linux

package plugin

import "errors"

func closeWorkerEgressGrant(string, EgressGrant) {}

func CheckWorkerSandbox() error {
	return errors.New("plugin Worker sandbox requires Linux")
}

func startManagedPluginWorker(*Manager, *Instance, string, string, *LogBuffer, bool) (pluginRuntime, error) {
	return nil, errors.New("server-side plugins require a Linux host with the Komari Worker sandbox")
}

func RunWorker() error {
	return errors.New("plugin Worker is unavailable on this platform")
}
