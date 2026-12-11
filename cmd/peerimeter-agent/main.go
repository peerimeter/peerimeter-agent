package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/cli"
	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/logging"
	"github.com/peerimeter/peerimeter-agent/internal/service"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if !isMaintenanceTunnelInvocation(args) {
		if err := service.LoadServiceEnvironment(); err != nil {
			_, _ = io.WriteString(stderr, err.Error()+"\n")
			return 2
		}
	}
	settings, err := config.LoadEnvironment()
	if err != nil {
		_, _ = io.WriteString(stderr, err.Error()+"\n")
		return 2
	}
	windowsService := runtime.GOOS == "windows" && service.IsNativeServiceProcess()
	handler, err := logging.NewHandler(settings.LogFormat, stderr)
	if err != nil {
		_, _ = io.WriteString(stderr, err.Error()+"\n")
		return 2
	}
	slog.SetDefault(slog.New(handler))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	finished := make(chan struct{})
	defer close(finished)
	shutdownRequested := make(chan struct{}, 1)
	if !windowsService {
		go func() {
			select {
			case <-finished:
				return
			case <-ctx.Done():
			case <-shutdownRequested:
			}
			timer := time.NewTimer(20 * time.Second)
			defer timer.Stop()
			select {
			case <-finished:
			case <-timer.C:
				select {
				case <-finished:
					return
				default:
				}
				logged := make(chan struct{})
				go func() {
					slog.Error("agent shutdown exceeded 20 seconds; tunnel or local peer name entries may still be active")
					close(logged)
				}()
				select {
				case <-logged:
				case <-time.After(100 * time.Millisecond):
				}
				select {
				case <-finished:
					return
				default:
				}
				os.Exit(1)
			}
		}()
	}
	run := func(ctx context.Context) error {
		if windowsService && !isMaintenanceTunnelInvocation(args) {
			serviceLog, err := logging.OpenDaemonLog()
			if err != nil {
				return fmt.Errorf("open Windows service startup log: %w", err)
			}
			stderr = io.MultiWriter(stderr, serviceLog)
			handler, err := logging.NewHandler(settings.LogFormat, stderr)
			if err != nil {
				return err
			}
			slog.SetDefault(slog.New(handler))
		}
		stopWatchdog := context.AfterFunc(ctx, func() {
			select {
			case shutdownRequested <- struct{}{}:
			default:
			}
		})
		defer stopWatchdog()
		if exitCode := cli.ExecuteWithEnvironment(ctx, args, stdout, stderr, settings); exitCode != 0 {
			if windowsService {
				slog.Error("Windows service command failed", "exit_code", exitCode)
				return fmt.Errorf("Windows service command exited with status %d", exitCode)
			}
			return syscall.EINVAL
		}
		return nil
	}
	var handled bool
	if isMaintenanceTunnelInvocation(args) {
		handled, err = service.DispatchNamed(ctx, windowsServiceNameForArgs(args), run)
	} else {
		handled, err = service.Dispatch(ctx, run)
	}
	if handled {
		if err != nil {
			return 1
		}
		return 0
	}
	return cli.ExecuteWithEnvironment(ctx, args, stdout, stderr, settings)
}

func windowsServiceNameForArgs(args []string) string {
	if !isMaintenanceTunnelInvocation(args) {
		return "PeerimeterAgent"
	}
	for index := 2; index < len(args); index++ {
		if args[index] == "--service-name" {
			if index+1 < len(args) {
				return args[index+1]
			}
			return "PeerimeterAgent"
		}
		if value, found := strings.CutPrefix(args[index], "--service-name="); found {
			return value
		}
	}
	return "PeerimeterAgent"
}

func isMaintenanceTunnelInvocation(args []string) bool {
	return len(args) >= 2 && args[0] == "maintenance" && args[1] == "run-tunnel"
}
