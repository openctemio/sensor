//go:build linux

package nuclei

import (
	"os"

	"golang.org/x/sys/unix"
)

// openPipe makes a named pipe at path and opens both ends: the reader ends
// when this writer and nuclei's are closed.
func openPipe(path string) (r, w *os.File, err error) {
	if err := unix.Mkfifo(path, 0o600); err != nil {
		return nil, nil, err
	}
	// The read end first: it waits for no writer.
	if r, err = openReadEnd(path); err != nil {
		return nil, nil, err
	}
	if w, err = os.OpenFile(path, os.O_WRONLY, 0); err != nil {
		_ = r.Close()
		return nil, nil, err
	}
	return r, w, nil
}

// openReadEnd opens the pipe for reading without waiting for a writer.
// Linux only: there Go polls the descriptor, so an empty pipe is waited
// for. On macOS it does not (Go issue 24164) and a read would fail instead.
func openReadEnd(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK, 0) //nolint:gosec // the run's own pipe
}
