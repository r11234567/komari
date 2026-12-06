//go:build !bundled_bubblewrap

package plugin

import (
	"errors"
	"os"
)

const bundledBubblewrap = ""

func openBundledBubblewrap() (*os.File, error) {
	return nil, errors.New("bubblewrap is not bundled in this build")
}
