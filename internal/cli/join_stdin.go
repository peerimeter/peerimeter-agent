package cli

import (
	"io"
	"os"

	"golang.org/x/term"
)

func implicitJoinTokenReady(input io.Reader) (bool, error) {
	if sized, ok := input.(interface{ Len() int }); ok {
		return sized.Len() > 0, nil
	}
	file, ok := input.(*os.File)
	if !ok || term.IsTerminal(int(file.Fd())) {
		return false, nil
	}
	return readReadyJoinFile(file)
}
