//go:build !linux

package nuclei

import (
	"errors"
	"os"
)

// errNoPipe: this system has no named pipe Go can wait on.
var errNoPipe = errors.New("no pollable named pipes on this system")

func openPipe(string) (r, w *os.File, err error) {
	return nil, nil, errNoPipe
}

func openReadEnd(string) (*os.File, error) { return nil, errNoPipe }
