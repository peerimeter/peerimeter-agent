package cli

import "github.com/spf13/cobra"

func newServiceRestartCommand(app *application) *cobra.Command {
	return newServiceAction(app, "restart", "Restart the installed native service")
}
