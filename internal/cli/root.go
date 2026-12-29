// Package cli exposes the static agent and optional service API command tree.
// Each command lives in its own source file; command factories keep flags
// isolated between invocations.
package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strconv"
	"strings"

	"golang.org/x/term"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
	"github.com/peerimeter/peerimeter-agent/internal/logging"
	"github.com/peerimeter/peerimeter-agent/internal/platform"
	"github.com/peerimeter/peerimeter-agent/internal/service"
	"github.com/spf13/cobra"
)

type application struct {
	out        io.Writer
	promptOut  io.Writer
	in         io.Reader
	backend    platform.Backend
	ran        bool
	debug      bool
	jsonOutput bool
	color      string
}

var (
	errUnknownFlag           = errors.New("unknown flag; use --help")
	errInvalidCommandFlags   = errors.New("invalid command flags; use --help")
	errUnexpectedPositionals = errors.New("unexpected positional arguments; use --help")
	errFormattedFlag         = errors.New("formatted flag error")
)

type formattedFlagError struct {
	message string
}

func (e formattedFlagError) Error() string { return e.message }
func (e formattedFlagError) Unwrap() error { return errFormattedFlag }

func (app *application) handle(f func(*cobra.Command) error) func(*cobra.Command, []string) error {
	return func(cmd *cobra.Command, _ []string) error { app.ran = true; return f(cmd) }
}

func (app *application) handleResponse(f func(*cobra.Command) error) func(*cobra.Command, []string) error {
	return app.handle(func(cmd *cobra.Command) error {
		if app.jsonOutput {
			return f(cmd)
		}
		original := app.out
		var raw bytes.Buffer
		app.out = &raw
		defer func() { app.out = original }()
		err := f(cmd)
		if raw.Len() > 0 {
			if renderErr := renderResponse(original, raw.Bytes(), shouldColor(original, app.color), outputWidth(original)); err == nil {
				err = renderErr
			}
		}
		return err
	})
}
func noArguments(_ *cobra.Command, args []string) error {
	if len(args) != 0 {
		return errUnexpectedPositionals
	}
	return nil
}
func Execute(ctx context.Context, args []string, out, errOut io.Writer) int {
	settings, err := config.LoadEnvironment()
	if err != nil {
		_, _ = io.WriteString(errOut, err.Error()+"\n")
		return 2
	}
	return ExecuteWithEnvironment(ctx, args, out, errOut, settings)
}
func ExecuteWithEnvironment(ctx context.Context, args []string, out, errOut io.Writer, settings config.Environment) int {
	backend, err := platform.SelectBackend(os.Getenv("PEERIMETER_WG_BACKEND"), os.Getenv("TERMUX_APP__PACKAGE_NAME"))
	if err == nil {
		selectedBackend, engineErr := platform.SelectEngine(os.Getenv("PEERIMETER_WG_ENGINE"), backend)
		if engineErr != nil && !isHelpOrVersionInvocation(args) {
			err = engineErr
		} else if engineErr == nil {
			backend = selectedBackend
		}
	}
	if err != nil {
		format := settings.LogFormat
		if requestedJSONOutput(args) {
			format = "json"
		}
		if service.IsNativeServiceProcess() {
			logNativeServiceCommandError(settings, requestedJSONOutput(args), formatCLIErrorMessage(format, err), false, err)
		}
		writeCLIError(errOut, format, err)
		return 2
	}
	return executeWithEnvironment(executionOptions{ctx: ctx, args: args, out: out, errOut: errOut, backend: backend, settings: settings})
}

func isHelpOrVersionInvocation(args []string) bool {
	root := newRootCommand(&application{out: io.Discard, promptOut: io.Discard, in: bytes.NewReader(nil)})
	root.InitDefaultHelpCmd()
	root.InitDefaultCompletionCmd()
	initHelpFlags(root)
	command, commandArgs, err := root.Find(args)
	if err != nil {
		return false
	}
	if command.ParseFlags(commandArgs) != nil {
		return false
	}
	helpFlag := command.Flags().Lookup("help")
	return command.Name() == "help" || command.Name() == "version" || helpFlag != nil && helpFlag.Value.String() == "true"
}

func initHelpFlags(command *cobra.Command) {
	command.InitDefaultHelpFlag()
	for _, child := range command.Commands() {
		initHelpFlags(child)
	}
}

func requestedJSONOutput(args []string) bool {
	requested := false
	for _, arg := range args {
		if arg == "--" {
			break
		}
		switch arg {
		case "--json":
			requested = true
		default:
			if strings.HasPrefix(arg, "--json=") {
				value, err := strconv.ParseBool(strings.TrimPrefix(arg, "--json="))
				requested = err == nil && value
			}
		}
	}
	return requested
}

func formatCLIErrorMessage(format string, err error) string {
	message := err.Error()
	if strings.EqualFold(strings.TrimSpace(format), "json") {
		return message
	}
	lines := strings.Split(strings.ReplaceAll(message, "\r\n", "\n"), "\n")
	parts := make([]string, 0, len(lines))
	for _, line := range lines {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			parts = append(parts, trimmed)
		}
	}
	if len(parts) == 0 {
		return message
	}
	return strings.Join(parts, "; ")
}

func writeCLIError(out io.Writer, format string, err error) {
	message := formatCLIErrorMessage(format, err)
	handler, handlerErr := logging.NewHandler(format, out)
	if handlerErr != nil {
		_, _ = io.WriteString(out, "ERROR: "+message+"\n")
		return
	}
	slog.New(handler).Error(message)
}

func execute(ctx context.Context, args []string, out, errOut io.Writer, backend platform.Backend) int {
	settings, err := config.LoadEnvironment()
	if err != nil {
		_, _ = io.WriteString(errOut, err.Error()+"\n")
		return 2
	}
	return executeWithEnvironment(executionOptions{ctx: ctx, args: args, out: out, errOut: errOut, backend: backend, settings: settings})
}

type executionOptions struct {
	ctx      context.Context
	args     []string
	out      io.Writer
	errOut   io.Writer
	backend  platform.Backend
	settings config.Environment
}

func executeWithEnvironment(options executionOptions) int {
	ctx, args, out, errOut, backend, settings := options.ctx, options.args, options.out, options.errOut, options.backend, options.settings
	app := &application{out: out, promptOut: errOut, in: os.Stdin, backend: backend}
	root := newRootCommand(app)
	root.SetArgs(args)
	err := root.ExecuteContext(ctx)
	if err == nil {
		return 0
	}
	if !app.ran {
		if isMissingRequiredInput(err) {
			showCommandHelpForMissingInput(root, args, err)
		} else {
			err = conciseCommandError(err)
		}
	}
	format := settings.LogFormat
	if app.jsonOutput {
		format = "json"
	}
	message := formatCLIErrorMessage(format, err)
	if service.IsNativeServiceProcess() {
		logNativeServiceCommandError(settings, app.jsonOutput, message, app.debug, err)
	}
	handler, handlerErr := logging.NewHandler(format, errOut)
	if handlerErr != nil {
		_, _ = io.WriteString(errOut, "ERROR: "+message+"\n")
	} else {
		logger := slog.New(handler)
		if app.debug {
			var attrs []any
			if resource, detail, ok := diagnostic.Resource(err); ok {
				if resource != "" {
					attrs = append(attrs, "resource", resource)
				}
				if detail != "" {
					attrs = append(attrs, "detail", detail)
				}
			}
			if trace, ok := diagnostic.StackTrace(err); ok {
				attrs = append(attrs, "stacktrace", trace)
			}
			logger.Error(message, attrs...)
		} else {
			logger.Error(message)
		}
	}
	if errors.Is(err, platform.ErrUnavailable) {
		return 3
	}
	return 1
}

func logNativeServiceCommandError(settings config.Environment, jsonOutput bool, message string, debug bool, err error) {
	file, openErr := logging.OpenDaemonLog()
	if openErr != nil {
		return
	}
	defer file.Close()
	format := settings.LogFormat
	if jsonOutput {
		format = "json"
	}
	handler, handlerErr := logging.NewDaemonHandlerWithLevel(format, settings.LogLevel, file)
	if handlerErr != nil {
		handler, handlerErr = logging.NewDaemonHandlerWithLevel("json", "info", file)
		if handlerErr != nil {
			return
		}
	}
	logger := slog.New(handler)
	if debug {
		var attrs []any
		if resource, detail, ok := diagnostic.Resource(err); ok {
			if resource != "" {
				attrs = append(attrs, "resource", resource)
			}
			if detail != "" {
				attrs = append(attrs, "detail", detail)
			}
		}
		if trace, ok := diagnostic.StackTrace(err); ok {
			attrs = append(attrs, "stacktrace", trace)
		}
		logger.Error(message, attrs...)
		return
	}
	logger.Error(message)
}

func conciseCommandError(err error) error {
	if strings.HasPrefix(err.Error(), "unknown command ") {
		return errors.New("unknown command; run 'peerimeter-agent --help' to list available commands")
	}
	if errors.Is(err, errFormattedFlag) || errors.Is(err, errUnknownFlag) || errors.Is(err, errInvalidCommandFlags) || errors.Is(err, errUnexpectedPositionals) {
		return err
	}
	return errors.New("invalid command arguments; run the command with --help to see accepted flags and arguments")
}

func formatFlagError(cmd *cobra.Command, err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	if strings.HasPrefix(msg, "unknown flag: ") {
		name := strings.TrimSpace(strings.TrimPrefix(msg, "unknown flag: "))
		if eq := strings.IndexByte(name, '='); eq >= 0 {
			name = name[:eq]
		}
		if name != "" {
			return formattedFlagError{message: fmt.Sprintf("unknown flag %s; use --help", name)}
		}
		return errUnknownFlag
	}
	if strings.HasPrefix(msg, "unknown shorthand flag: ") {
		rest := strings.TrimPrefix(msg, "unknown shorthand flag: ")
		if first := strings.IndexByte(rest, '\''); first >= 0 {
			if second := strings.IndexByte(rest[first+1:], '\''); second > 0 {
				short := "-" + rest[first+1:first+1+second]
				return formattedFlagError{message: fmt.Sprintf("unknown flag %s; use --help", short)}
			}
		}
		return errUnknownFlag
	}
	if strings.HasPrefix(msg, "flag needs an argument: ") {
		rest := strings.TrimSpace(strings.TrimPrefix(msg, "flag needs an argument: "))
		flagLabel := rest
		if strings.HasPrefix(rest, "'") {
			if end := strings.IndexByte(rest[1:], '\''); end > 0 {
				flagLabel = "-" + rest[1:1+end]
			}
		}
		if expected := lookupFlagExpectedForm(cmd, flagLabel); expected != "" {
			return formattedFlagError{message: fmt.Sprintf("flag %s requires a value (%s); use --help", flagLabel, expected)}
		}
		if flagLabel != "" {
			return formattedFlagError{message: fmt.Sprintf("flag %s requires a value; use --help", flagLabel)}
		}
		return errInvalidCommandFlags
	}
	if strings.HasPrefix(msg, "invalid argument ") {
		if forIdx := strings.Index(msg, ` for "`); forIdx >= 0 {
			afterFor := msg[forIdx+len(` for "`):]
			if endQuote := strings.IndexByte(afterFor, '"'); endQuote > 0 {
				flagLabel := afterFor[:endQuote]
				if expected := lookupFlagExpectedForm(cmd, flagLabel); expected != "" {
					return formattedFlagError{message: fmt.Sprintf("invalid value for flag %s (%s); use --help", flagLabel, expected)}
				}
				return formattedFlagError{message: fmt.Sprintf("invalid value for flag %s; use --help", flagLabel)}
			}
		}
		return errInvalidCommandFlags
	}
	return errInvalidCommandFlags
}

func lookupFlagExpectedForm(cmd *cobra.Command, flagLabel string) string {
	if cmd == nil {
		return ""
	}
	var longName, shortName string
	for _, part := range strings.Split(flagLabel, ",") {
		part = strings.TrimSpace(part)
		switch {
		case strings.HasPrefix(part, "--"):
			longName = strings.TrimPrefix(part, "--")
		case strings.HasPrefix(part, "-") && len(part) == 2:
			shortName = strings.TrimPrefix(part, "-")
		}
	}
	flag := cmd.Flags().Lookup(longName)
	if flag == nil && longName != "" {
		flag = cmd.InheritedFlags().Lookup(longName)
	}
	if flag == nil && shortName != "" {
		flag = cmd.Flags().ShorthandLookup(shortName)
		if flag == nil {
			flag = cmd.InheritedFlags().ShorthandLookup(shortName)
		}
	}
	if flag == nil || flag.Value == nil {
		return ""
	}
	switch flag.Value.Type() {
	case "int", "int8", "int16", "int32", "int64", "uint", "uint8", "uint16", "uint32", "uint64":
		return "expected integer"
	case "bool":
		return "expected true or false"
	case "duration":
		return "expected duration such as 10s or 5m"
	case "string":
		return "expected string"
	case "stringSlice", "stringArray":
		return "expected string list"
	default:
		return "expected " + flag.Value.Type()
	}
}

func showCommandHelpForMissingInput(root *cobra.Command, args []string, executeErr error) {
	if !isMissingRequiredInput(executeErr) {
		return
	}
	command, _, err := root.Find(args)
	if err == nil {
		_ = command.Help()
	}
}

func isMissingRequiredInput(err error) bool {
	if err == nil {
		return false
	}
	message := err.Error()
	if strings.HasPrefix(message, "required flag(s)") && strings.HasSuffix(message, "not set") {
		return true
	}
	if strings.Contains(message, "requires at least") && strings.Contains(message, "only received") {
		return true
	}
	var required, received int
	if _, scanErr := fmt.Sscanf(message, "accepts %d arg(s), received %d", &required, &received); scanErr == nil {
		return received < required
	}
	return false
}

func newRootCommand(app *application) *cobra.Command {
	root := &cobra.Command{
		Use:   "peerimeter-agent",
		Short: "Cross-platform WireGuard agent with offline and service API modes",
		Long: `Cross-platform WireGuard agent.

Static WireGuard operation works without a Peerimeter service. Use join to
register with a service-managed network and sync to refresh this node's
registration and peer list.

Use "peerimeter-agent info" to view environment variables and resolved directories.`,
		SilenceUsage:       true,
		SilenceErrors:      true,
		DisableSuggestions: true,
		RunE: app.handle(func(cmd *cobra.Command) error {
			if err := renderVersion(app.out, shouldColor(app.out, app.color)); err != nil {
				return err
			}
			if err := cmd.Help(); err != nil {
				return err
			}
			return checkForUpgrade(cmd.Context(), app.out, app.color, false, false)
		}),
	}
	root.PersistentPreRunE = func(*cobra.Command, []string) error {
		if app.color != "auto" && app.color != "always" && app.color != "never" {
			return errors.New("color must be auto, always or never")
		}
		return nil
	}
	root.SetOut(app.out)
	root.PersistentFlags().StringVar(&app.color, "color", "auto", "Color mode: auto, always or never (auto respects NO_COLOR)")
	root.PersistentFlags().BoolVar(&app.jsonOutput, "json", false, "Use JSON output and structured logs where supported")
	root.PersistentFlags().BoolVar(&app.debug, "debug", false, "include concrete resource paths, captured stack trace, and service API response details on errors")
	var showHidden bool
	root.Flags().BoolVar(&showHidden, "all", false, "List all commands, including hidden commands")
	defaultHelp := root.HelpFunc()
	root.SetHelpFunc(func(cmd *cobra.Command, args []string) {
		if cmd == root && showHidden {
			restore := showHiddenCommands(root)
			defer restore()
		}
		defaultHelp(cmd, args)
	})
	root.SetErr(io.Discard)
	root.SetFlagErrorFunc(func(cmd *cobra.Command, err error) error {
		return formatFlagError(cmd, err)
	})
	helpCommand := &cobra.Command{Use: "help [command]", Short: "Show command help", RunE: func(_ *cobra.Command, args []string) error {
		app.ran = true
		if showHidden && len(args) == 0 {
			restore := showHiddenCommands(root)
			defer restore()
			return root.Help()
		}
		target, remaining, err := root.Find(args)
		if err != nil || len(remaining) != 0 {
			return errors.New("unknown help topic; use --help")
		}
		return target.Help()
	}}
	helpCommand.Flags().BoolVar(&showHidden, "all", false, "List all commands, including hidden commands")
	root.SetHelpCommand(helpCommand)
	root.AddCommand(newVersionCommand(app), newInfoCommand(app), newUpdateCommand(app), newSelfUpdateCommand(app), newMaintenanceCommand(app), newUpdateHelperCommand(app), newUpdateRecoveryHelperCommand(app), newManagedUpdateRunnerCommand(app), newGenerateExampleCommand(app), newConfigureCommand(app), newJoinCommand(app), newCredentialCommand(app), newLeaveCommand(app), newRunCommand(app), newDaemonCommand(app), newValidateConfigCommand(app), newStatusCommand(app), newWGCommand(app), newSyncCommand(app), newStopCommand(app), newServiceCommand(app), newUninstallCommand(app), newRegisterInstallationCommand(app), newStunCommand(app))
	requireSubcommandActions(root, app)
	return root
}

func requireSubcommandActions(root *cobra.Command, app *application) {
	for _, command := range root.Commands() {
		requireSubcommandAction(command, app)
	}
}

func requireSubcommandAction(command *cobra.Command, app *application) {
	if command.HasAvailableSubCommands() && !command.Runnable() {
		command.Args = cobra.MinimumNArgs(1)
		command.RunE = func(cmd *cobra.Command, args []string) error {
			app.ran = true
			if len(args) > 0 {
				return errors.New("unknown subcommand; use --help")
			}
			if err := cmd.Help(); err != nil {
				return err
			}
			return fmt.Errorf("%s requires a subcommand", cmd.CommandPath())
		}
	}
	for _, child := range command.Commands() {
		requireSubcommandAction(child, app)
	}
}

func showHiddenCommands(root *cobra.Command) func() {
	var hidden []*cobra.Command
	var visit func(*cobra.Command)
	visit = func(parent *cobra.Command) {
		for _, command := range parent.Commands() {
			if command.Hidden {
				hidden = append(hidden, command)
				command.Hidden = false
			}
			visit(command)
		}
	}
	visit(root)
	return func() {
		for _, command := range hidden {
			command.Hidden = true
		}
	}
}

func outputWidth(out io.Writer) int {
	if file, ok := out.(*os.File); ok {
		if width, _, err := term.GetSize(int(file.Fd())); err == nil {
			return width
		}
	}
	return 80
}
