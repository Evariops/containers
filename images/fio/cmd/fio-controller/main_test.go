package main

import (
	"bytes"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// The report is the last thing fio writes before it exits: all of it is there once the run is done.
func TestTheLastReportIsKept(t *testing.T) {
	report := bytes.Repeat([]byte("r"), 32*1024)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "report"), report, 0o600); err != nil {
		t.Fatal(err)
	}
	fioPath = filepath.Join(dir, "fio")
	if err := os.WriteFile(fioPath, []byte("#!/bin/sh\ncat \"$1\"\ncat \"$1\" >&2\nexit 3\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	// Many at once: the exit then often comes before the output is read.
	var wg sync.WaitGroup
	for range 64 {
		wg.Go(func() {
			for range 20 {
				c := NewController(nil)
				if err := c.Start([]string{filepath.Join(dir, "report")}); err != nil {
					t.Error(err)
					return
				}
				<-c.WaitDone()
				if got := len(c.outputBuf.Bytes()); got != 2*len(report) {
					t.Errorf("%d bytes of output, instead of %d", got, 2*len(report))
				}
				if code := c.GetStatus().ExitCode; code == nil || *code != 3 {
					t.Errorf("exit code %v, instead of 3", code)
				}
			}
		})
	}
	wg.Wait()
}
