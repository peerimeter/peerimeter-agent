// Package diagnostic adds source locations to errors while preserving their
// original identity for errors.Is and errors.As.
package diagnostic

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
)

type stackError struct {
	err   error
	stack string
}

func (e *stackError) Error() string      { return e.err.Error() }
func (e *stackError) Unwrap() error      { return e.err }
func (e *stackError) StackTrace() string { return e.stack }

type resourceError struct {
	err      error
	resource string
	detail   string
}

func (e *resourceError) Error() string                     { return e.err.Error() }
func (e *resourceError) Unwrap() error                     { return e.err }
func (e *resourceError) ResourceDetails() (string, string) { return e.resource, e.detail }

// WithResource attaches a concrete resource path and optional diagnostic detail
// to err without altering err.Error(). Callers can surface these with --debug.
func WithResource(err error, resource, detail string) error {
	if err == nil || (resource == "" && detail == "") {
		return err
	}
	return &resourceError{err: err, resource: resource, detail: detail}
}

// Resource returns the concrete resource path and optional diagnostic detail
// attached to err or one of its causes.
func Resource(err error) (string, string, bool) {
	var res interface{ ResourceDetails() (string, string) }
	if !errors.As(err, &res) {
		return "", "", false
	}
	resource, detail := res.ResourceDetails()
	if resource == "" && detail == "" {
		return "", "", false
	}
	return resource, detail, true
}

// Wrap records the current call stack and retains err as the wrapped cause.
func Wrap(err error) error {
	if err == nil {
		return nil
	}
	var existing interface{ StackTrace() string }
	if errors.As(err, &existing) {
		return err
	}
	pcs := make([]uintptr, 32)
	var n int
	for {
		n = runtime.Callers(2, pcs)
		if n < len(pcs) {
			break
		}
		pcs = make([]uintptr, len(pcs)*2)
	}
	frames := runtime.CallersFrames(pcs[:n])
	var trace strings.Builder
	for {
		frame, more := frames.Next()
		_, _ = fmt.Fprintf(&trace, "%s\n\t%s:%d\n", frame.Function, frame.File, frame.Line)
		if !more {
			break
		}
	}
	return &stackError{err: err, stack: trace.String()}
}

// StackTrace returns a captured stack trace from err or one of its causes.
func StackTrace(err error) (string, bool) {
	var traced interface{ StackTrace() string }
	if !errors.As(err, &traced) {
		return "", false
	}
	return traced.StackTrace(), true
}
