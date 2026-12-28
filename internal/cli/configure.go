package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/peerimeter/peerimeter-agent/internal/paths"
	"github.com/peerimeter/peerimeter-agent/internal/service"
	"github.com/spf13/cobra"
)

const (
	configureActionInstallService = "install_service"
	configureActionSkipService    = "skip_service"
)

func newConfigureCommand(app *application) *cobra.Command {
	var installService, skipService bool
	var joinOpts joinOptions
	var authMode string
	var dirs paths.Options

	cmd := &cobra.Command{
		Use:   "configure",
		Short: "Interactively configure the system service and enroll this agent",
		Long:  "Guide initial agent setup in two steps: optionally install and enable the native OS service, then run the join enrollment flow (browser or QR code authorization).",
		Args:  noArguments,
		RunE: app.handleResponse(func(cmd *cobra.Command) error {
			if installService && skipService {
				return errors.New("--install-service and --skip-service cannot be used together")
			}
			parsedAuthMode, err := parseJoinAuthMode(authMode)
			if err != nil {
				return err
			}
			joinOpts.authMode = parsedAuthMode
			joinOpts.dirs = dirs
			joinOpts.tokenFileSet = cmd.Flags().Changed("token-file")
			joinOpts.listenPortSet = cmd.Flags().Changed("listen-port")
			if cmd.Flags().Changed("token") && strings.TrimSpace(joinOpts.token) == "" {
				return errors.New("explicit --token cannot be empty")
			}
			if joinOpts.tokenFileSet && strings.TrimSpace(joinOpts.tokenFile) == "" {
				return errors.New("--token-file requires a file path or - for stdin")
			}
			if joinOpts.token != "" && joinOpts.tokenFileSet {
				return errors.New("--token and --token-file cannot be used together")
			}
			var installedServiceCfg *service.Config
			installedByConfigure := false
			shouldInstall := installService
			if !installService && !skipService && isInteractiveTerminalIO(app.in, app.promptOut) {
				choice, err := promptConfigureServiceChoice(app)
				if err != nil {
					return err
				}
				shouldInstall = choice == configureActionInstallService
			}
			if shouldInstall {
				cfg := service.Config{
					ConfigDirectory:  dirs.ConfigDir,
					StateDirectory:   dirs.StateDir,
					RuntimeDirectory: dirs.RuntimeDir,
					Operator:         joinOpts.operator,
					DirectoryMode:    true,
				}
				status, statusErr := service.Inspect()
				if statusErr == nil && status.Installed {
					installedServiceCfg = &cfg
					if _, err := fmt.Fprintln(app.promptOut, "Peerimeter Agent service is already installed; continuing to enrollment."); err != nil {
						return err
					}
				} else {
					if err := prepareAndInstallDirectoryService(cmd.Context(), cfg); err != nil {
						return err
					}
					installedServiceCfg = &cfg
					installedByConfigure = true
					if _, err := fmt.Fprintln(app.promptOut, "Peerimeter Agent service installed and enabled."); err != nil {
						return err
					}
				}
			}
			if joinOpts.token == "" && !joinOpts.tokenFileSet {
				if ready, err := implicitJoinTokenReady(app.in); err != nil {
					return err
				} else if ready {
					joinOpts.tokenFile = "-"
				}
			}
			if err := runJoin(cmd.Context(), app, joinOpts); err != nil {
				if installedServiceCfg != nil {
					_ = service.SecureDirectoryFiles(*installedServiceCfg)
					if installedByConfigure {
						_ = service.Manage("uninstall", *installedServiceCfg)
					}
				}
				return err
			}
			if installedServiceCfg != nil {
				if err := service.SecureDirectoryFiles(*installedServiceCfg); err != nil {
					return fmt.Errorf("network enrollment succeeded, but securing service files failed (run 'peerimeter-agent service start' after fixing permissions): %w", err)
				}
				if err := service.Manage("start", *installedServiceCfg); err != nil {
					return fmt.Errorf("network enrollment succeeded, but starting the Peerimeter Agent service failed (run 'peerimeter-agent service start' to retry): %w", err)
				}
				if _, err := fmt.Fprintln(app.promptOut, "Peerimeter Agent service started."); err != nil {
					return err
				}
			}
			return nil
		}),
	}

	cmd.Flags().BoolVar(&installService, "install-service", false, "Install and enable the native OS service without prompting")
	cmd.Flags().BoolVar(&skipService, "skip-service", false, "Skip native OS service installation without prompting")
	cmd.Flags().StringVar(&authMode, "auth-mode", "", "Enrollment authorization mode: browser or qr_code")
	cmd.Flags().StringVar(&joinOpts.apiURL, "api-url", "", "Service API URL for enrollment authorization")
	cmd.Flags().StringVar(&joinOpts.token, "token", "", "Join token (prefer --token-file for sensitive values)")
	cmd.Flags().StringVar(&joinOpts.tokenFile, "token-file", "", "Read join token from this file, or - for stdin")
	cmd.Flags().StringVar(&joinOpts.nodeID, "node-id", "", "Optional stable node ID (defaults to hostname)")
	cmd.Flags().IntVar(&joinOpts.listenPort, "listen-port", 0, "WireGuard UDP listen port (allocated automatically when omitted)")
	cmd.Flags().StringVar(&joinOpts.operator, "operator", "", "Authorized local username/UID or Windows account/SID")
	cmd.Flags().BoolVar(&joinOpts.allowInsecureHTTP, "allow-insecure-http", false, "Allow non-local HTTP API URLs (sends credentials without TLS)")
	directoryFlags(cmd, &dirs)
	return cmd
}

func promptConfigureServiceChoice(app *application) (string, error) {
	choices := []selectChoice{
		{
			id:          configureActionInstallService,
			title:       "Install and enable system service",
			description: "Register Peerimeter Agent as a native OS service enabled on boot",
		},
		{
			id:          configureActionSkipService,
			title:       "Skip service installation",
			description: "Proceed directly to joining a network",
		},
	}
	return promptSelectChoice(app.in, app.promptOut, "Peerimeter Agent setup — step 1 of 2: System service", choices, shouldColor(app.promptOut, app.color))
}
