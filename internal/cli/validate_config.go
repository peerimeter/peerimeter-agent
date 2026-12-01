package cli

import (
	"github.com/peerimeter/peerimeter-agent/internal/paths"
	"github.com/spf13/cobra"
	"path/filepath"
)

func newValidateConfigCommand(app *application) *cobra.Command {
	var path, override string
	var options paths.Options
	cmd := &cobra.Command{Use: "validate-config", Short: "Validate static YAML and protected key without OS changes", Args: noArguments, RunE: app.handleResponse(func(cmd *cobra.Command) error {
		layout, err := paths.Resolve(options)
		if err != nil {
			return err
		}
		if path == "" {
			path = filepath.Join(layout.ConfigDir, "service.yaml")
		}
		return staticCommand(staticCommandOptions{ctx: cmd.Context(), commandName: cmd.Name(), path: path, override: override, layout: layout, out: app.out, backend: app.backend})
	})}
	cmd.Flags().StringVar(&path, "config", "", "Direct static YAML path (overrides installed configuration)")
	cmd.Flags().StringVar(&override, "interface", "", "Linux-only local interface name override")
	directoryFlags(cmd, &options)
	return cmd
}
