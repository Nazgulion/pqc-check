//go:build !windows

package main

import (
	"io"
	"os"
)

// enableVT reports whether w can show ANSI escapes; terminals outside
// Windows always can.
func enableVT(w io.Writer) bool {
	_, ok := w.(*os.File)
	return ok
}
