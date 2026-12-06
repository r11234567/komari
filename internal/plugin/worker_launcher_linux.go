package plugin

import "os"

const systemWorkerLauncher = "/usr/bin/bwrap"

func openWorkerLauncher() (string, *os.File, error) {
	err := checkWorkerLauncher(systemWorkerLauncher)
	// An installed launcher can have a host AppArmor rule tied to its path.
	// The Docker profile also requires this exact path for its transition.
	if err == nil || len(bundledBubblewrap) == 0 || os.Getenv("KOMARI_DEPLOYMENT") == "docker" {
		return systemWorkerLauncher, nil, err
	}
	file, err := openBundledBubblewrap()
	return "/proc/self/fd/4", file, err
}
