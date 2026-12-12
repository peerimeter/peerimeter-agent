package logging

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
	"github.com/peerimeter/peerimeter-agent/internal/installstate"
	"github.com/peerimeter/peerimeter-agent/internal/paths"
	"gopkg.in/natefinch/lumberjack.v2"
)

const serviceLogName = "peerimeter-agent.log"

func ServiceLogPath() string {
	directory := paths.LogDirectory()
	if directory == "" {
		return ""
	}
	return filepath.Join(directory, serviceLogName)
}

// OpenDaemonLog opens the protected rotating log used by service logs.
func OpenDaemonLog() (io.WriteCloser, error) {
	filename := ServiceLogPath()
	if filename == "" {
		return nil, errors.New("cannot determine service log directory")
	}
	directory := filepath.Dir(filename)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return nil, diagnostic.WithResource(errors.New("cannot create service log directory"), directory, err.Error())
	}
	if err := prepareServiceLogDirectory(directory); err != nil {
		return nil, diagnostic.WithResource(errors.New("service log directory cannot be safely prepared"), directory, err.Error())
	}
	if err := installstate.CheckDirectoryWithPolicy(directory, true); err != nil {
		return nil, diagnostic.WithResource(fmt.Errorf("service log directory cannot be safely prepared: %w", err), directory, err.Error())
	}
	if err := secureServiceLogDirectory(directory); err != nil {
		return nil, diagnostic.WithResource(errors.New("cannot protect service log directory"), directory, err.Error())
	}
	if err := installstate.CheckDirectory(directory); err != nil {
		return nil, diagnostic.WithResource(errors.New("service log directory is not protected"), directory, err.Error())
	}
	if _, err := os.Lstat(filename); err == nil {
		if err := installstate.CheckPrivateFile(filename); err != nil {
			return nil, diagnostic.WithResource(errors.New("service log file is not protected"), filename, err.Error())
		}
	} else if !os.IsNotExist(err) {
		return nil, diagnostic.WithResource(errors.New("cannot inspect service log file"), filename, err.Error())
	}
	return &lumberjack.Logger{Filename: filename, MaxSize: 8, MaxBackups: 3}, nil
}
