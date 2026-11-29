package diagnostic

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestWrapPreservesCauseAndStack(t *testing.T) {
	cause := &os.PathError{Op: "open", Path: "config.json", Err: os.ErrNotExist}
	err := Wrap(cause)
	var pathErr *os.PathError
	if err.Error() != cause.Error() || !errors.Is(err, os.ErrNotExist) || !errors.As(err, &pathErr) || pathErr != cause {
		t.Fatalf("lost original error: %v", err)
	}
	outer := fmt.Errorf("load: %w", err)
	trace, ok := StackTrace(outer)
	if !ok || !strings.Contains(trace, "TestWrapPreservesCauseAndStack") || !strings.Contains(trace, "error_test.go:") {
		t.Fatalf("missing caller stack: %q", trace)
	}
	if Wrap(outer) != outer {
		t.Fatal("replaced original stack")
	}
}

func TestUntracedErrors(t *testing.T) {
	if Wrap(nil) != nil {
		t.Fatal("wrapped nil")
	}
	for _, err := range []error{nil, errors.New("plain")} {
		if trace, ok := StackTrace(err); ok || trace != "" {
			t.Fatalf("unexpected stack: %q", trace)
		}
		if res, detail, ok := Resource(err); ok || res != "" || detail != "" {
			t.Fatalf("unexpected resource: %q %q", res, detail)
		}
	}
}

func TestWithResourcePreservesMessageAndCause(t *testing.T) {
	cause := errors.New("permission denied")
	err := WithResource(cause, "/tmp/example", "mode=0775")
	if err.Error() != cause.Error() || !errors.Is(err, cause) {
		t.Fatalf("lost cause: %v", err)
	}
	outer := Wrap(fmt.Errorf("wrapped: %w", err))
	res, detail, ok := Resource(outer)
	if !ok || res != "/tmp/example" || detail != "mode=0775" {
		t.Fatalf("Resource() = (%q, %q, %v), want (/tmp/example, mode=0775, true)", res, detail, ok)
	}
}
