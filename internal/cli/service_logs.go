package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
	"github.com/peerimeter/peerimeter-agent/internal/logging"
	"github.com/spf13/cobra"
)

const maxServiceLogBytes = 9 << 20

func newServiceLogsCommand(app *application) *cobra.Command {
	var lines int
	var follow bool
	cmd := &cobra.Command{
		Use:   "logs",
		Short: "Show or follow native service runtime logs",
		Args:  noArguments,
		RunE: app.handle(func(cmd *cobra.Command) error {
			if lines < 1 {
				return errors.New("--lines must be greater than zero")
			}
			return showServiceLogs(cmd.Context(), logging.ServiceLogPath(), lines, follow, app.out)
		}),
	}
	cmd.Flags().IntVarP(&lines, "lines", "n", 100, "Number of recent log lines to show")
	cmd.Flags().BoolVarP(&follow, "follow", "f", false, "Continue showing new log entries")
	return cmd
}

func showServiceLogs(ctx context.Context, path string, lines int, follow bool, out io.Writer) error {
	if path == "" {
		return errors.New("cannot determine service log directory")
	}
	file, err := openServiceLog(path)
	if os.IsNotExist(err) {
		return diagnostic.WithResource(errors.New("no service logs found; start the service first (check 'peerimeter-agent service status')"), path, err.Error())
	}
	if err != nil {
		return diagnostic.WithResource(errors.New("cannot open service logs"), path, err.Error())
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return diagnostic.WithResource(errors.New("cannot inspect service logs"), path, err.Error())
	}
	initialSize := info.Size()
	start := initialSize - maxServiceLogBytes
	if start < 0 {
		start = 0
	}
	data, err := io.ReadAll(io.NewSectionReader(file, start, initialSize-start))
	if err != nil {
		return diagnostic.WithResource(errors.New("cannot read service logs"), path, err.Error())
	}
	if _, err := io.WriteString(out, lastLogLines(data, lines)); err != nil {
		return err
	}
	if !follow {
		return nil
	}
	follower := serviceLogFollower{file: file, offset: initialSize}
	defer func() {
		if follower.file != file {
			_ = follower.file.Close()
		}
	}()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := follower.writeNewData(path, out); err != nil {
				return err
			}
		}
	}
}

func lastLogLines(data []byte, count int) string {
	entries := bytes.SplitAfter(data, []byte{'\n'})
	if len(entries) > 0 && len(entries[len(entries)-1]) == 0 {
		entries = entries[:len(entries)-1]
	}
	if len(entries) > count {
		entries = entries[len(entries)-count:]
	}
	return string(bytes.Join(entries, nil))
}

type serviceLogFollower struct {
	file   *os.File
	offset int64
}

func (follower *serviceLogFollower) writeNewData(path string, out io.Writer) error {
	currentInfo, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return diagnostic.WithResource(errors.New("cannot inspect service logs"), path, err.Error())
	}
	previousInfo, err := follower.file.Stat()
	if err != nil {
		return diagnostic.WithResource(errors.New("cannot inspect open service log"), path, err.Error())
	}
	if previousInfo.Size() < follower.offset {
		follower.offset = 0
	}
	if err := copyLogRange(path, follower.file, follower.offset, previousInfo.Size(), out); err != nil {
		return err
	}
	follower.offset = previousInfo.Size()
	if os.SameFile(previousInfo, currentInfo) {
		return nil
	}
	currentFile, err := openServiceLog(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return diagnostic.WithResource(errors.New("cannot reopen service logs"), path, err.Error())
	}
	if err := follower.file.Close(); err != nil {
		currentFile.Close()
		return diagnostic.WithResource(errors.New("cannot close rotated service log"), path, err.Error())
	}
	follower.file = currentFile
	follower.offset = 0
	currentInfo, err = currentFile.Stat()
	if err != nil {
		return diagnostic.WithResource(errors.New("cannot inspect new service log"), path, err.Error())
	}
	if err := copyLogRange(path, currentFile, 0, currentInfo.Size(), out); err != nil {
		return err
	}
	follower.offset = currentInfo.Size()
	return nil
}

func copyLogRange(path string, file *os.File, start, end int64, out io.Writer) error {
	if end <= start {
		return nil
	}
	_, err := io.Copy(out, io.NewSectionReader(file, start, end-start))
	if err != nil {
		return diagnostic.WithResource(errors.New("cannot read new service log entries"), path, err.Error())
	}
	return nil
}
