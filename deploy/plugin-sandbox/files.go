//go:build linux

package pluginsandbox

import (
	"embed"
	"os"
	"path/filepath"
)

//go:embed compose.yml docker-seccomp-komari.json komari-plugin-docker.apparmor setup-docker-sandbox.sh README.md NOTICE LICENSE.*
var files embed.FS

// Export creates a new directory so existing host policy files are never replaced.
func Export(dir string) error {
	if err := os.Mkdir(dir, 0755); err != nil {
		return err
	}
	entries, err := files.ReadDir(".")
	if err != nil {
		return err
	}
	for _, entry := range entries {
		data, err := files.ReadFile(entry.Name())
		if err != nil {
			return err
		}
		file, err := os.OpenFile(filepath.Join(dir, entry.Name()), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
		if err != nil {
			return err
		}
		_, writeErr := file.Write(data)
		closeErr := file.Close()
		if writeErr != nil {
			return writeErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}
