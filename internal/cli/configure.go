package cli

import (
	"errors"
	"fmt"
	"runtime"
	"strings"

	"github.com/peerimeter/peerimeter-agent/internal/paths"
	"github.com/peerimeter/peerimeter-agent/internal/platform"
	"github.com/peerimeter/peerimeter-agent/internal/service"
	"github.com/spf13/cobra"
)

const (
	configureActionInstallService = "install_service"
	configureActionSkipService    = "skip_service"
	configureEngineAuto           = "auto"
	configureEngineKernel         = "kernel"
	configureEngineUserspace      = "userspace"
)

func parseConfigureEngine(raw, goos string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", configureEngineAuto:
		return "", nil
	case configureEngineKernel:
		if goos == "darwin" || goos == "android" {
			return "", errors.New("--engine kernel is not supported on this platform; use userspace or auto")
		}
		return configureEngineKernel, nil
	case configureEngineUserspace:
		return configureEngineUserspace, nil
	default:
		return "", errors.New("--engine must be auto, kernel, or userspace")
	}
}

func serviceEnvForEngine(engine string) []string {
	if engine == configureEngineKernel || engine == configureEngineUserspace {
		return []string{"PEERIMETER_WG_ENGINE=" + engine}
	}
	return nil
}

func configureEngineChoices(goos string) []selectChoice {
	var choices []selectChoice
	if goos != "darwin" && goos != "android" {
		choices = append(choices, selectChoice{
			id:          configureEngineKernel,
			title:       "Kernel (PEERIMETER_WG_ENGINE=kernel)",
			description: "Native kernel WireGuard; STUN probes separately",
		})
	}
	choices = append(choices,
		selectChoice{
			id:          configureEngineUserspace,
			title:       "Userspace + active-socket STUN (PEERIMETER_WG_ENGINE=userspace)",
			description: "Embedded WireGuard engine; probes STUN through the active UDP socket",
		},
		selectChoice{
			id:          configureEngineAuto,
			title:       "Auto (platform default)",
			description: "Leave PEERIMETER_WG_ENGINE unset (kernel on Linux/Windows, userspace on macOS)",
		},
	)
	return choices
}

func newConfigureCommand(app *application) *cobra.Command {
	var installService, skipService bool
	var joinOpts joinOptions
	var authMode, engine string
	var dirs paths.Options

	cmd := &cobra.Command{
		Use:   "configure",
		Short: "Interactively configure the system service and enroll this agent",
		Long:  "Guide initial agent setup: optionally install and enable the native OS service (choosing kernel or userspace WireGuard / STUN socket mode via service environment), then run the join enrollment flow (browser or QR code authorization).",
		Args:  noArguments,
		RunE: app.handleResponse(func(cmd *cobra.Command) error {
			if installService && skipService {
				return errors.New("--install-service and --skip-service cannot be used together")
			}
			if skipService && cmd.Flags().Changed("engine") {
				return errors.New("--engine cannot be used with --skip-service; it only configures the service environment during installation")
			}
			parsedAuthMode, err := parseJoinAuthMode(authMode)
			if err != nil {
				return err
			}
			parsedEngine, err := parseConfigureEngine(engine, runtime.GOOS)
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
					message := "Peerimeter Agent service is already installed; continuing to enrollment."
					if cmd.Flags().Changed("engine") {
						message = "Peerimeter Agent service is already installed; its existing PEERIMETER_WG_ENGINE setting remains unchanged. Reinstall the service to change it."
					}
					if _, err := fmt.Fprintln(app.promptOut, message); err != nil {
						return err
					}
				} else {
					selectedEngine := parsedEngine
					if !cmd.Flags().Changed("engine") && isInteractiveTerminalIO(app.in, app.promptOut) {
						choice, err := promptConfigureEngineChoice(app)
						if err != nil {
							return err
						}
						selectedEngine, err = parseConfigureEngine(choice, runtime.GOOS)
						if err != nil {
							return err
						}
					}
					cfg.Environment = serviceEnvForEngine(selectedEngine)
					if err := prepareAndInstallDirectoryService(cmd.Context(), cfg); err != nil {
						return err
					}
					if selectedEngine != "" && app.backend != nil {
						if serviceBackend, engineErr := platform.SelectEngine(selectedEngine, app.backend); engineErr == nil {
							app.backend = serviceBackend
						}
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
	cmd.Flags().StringVar(&engine, "engine", "", "Service WireGuard engine (sets PEERIMETER_WG_ENGINE): auto, kernel, or userspace")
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

func promptConfigureEngineChoice(app *application) (string, error) {
	return promptSelectChoice(app.in, app.promptOut, "Peerimeter Agent setup — WireGuard engine & STUN socket mode", configureEngineChoices(runtime.GOOS), shouldColor(app.promptOut, app.color))
}
