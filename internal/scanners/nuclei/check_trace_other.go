//go:build !unix

package nuclei

import (
	"errors"
	"os"
)

func openPipe(string) (r, w *os.File, err error) {
	return nil, nil, errors.New("no named pipes on this system")
}
