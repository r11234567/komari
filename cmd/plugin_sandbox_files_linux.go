package cmd

import (
	pluginsandbox "github.com/komari-monitor/komari/deploy/plugin-sandbox"
	"github.com/spf13/cobra"
)

func init() {
	RootCmd.AddCommand(&cobra.Command{
		Use:   "plugin-sandbox-files DIRECTORY",
		Short: "Export the bundled Docker sandbox profiles and Compose example to a new directory",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			return pluginsandbox.Export(args[0])
		},
	})
}
