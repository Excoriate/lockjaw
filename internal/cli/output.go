package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/Excoriate/lockjaw/internal/model"
	"github.com/Excoriate/lockjaw/internal/report"
)

func write(w io.Writer, b []byte) error {
	n, err := w.Write(b)
	if err == nil && n != len(b) {
		return io.ErrShortWrite
	}
	return err
}

// Publish only after a full render. The temp file is private, even if an old
// report at the same path had broader permissions.
func publish(name string, data []byte, replace bool) error {
	if name == "" || name == "-" {
		return write(os.Stdout, data)
	}
	if old, err := os.Lstat(name); err == nil && !old.Mode().IsRegular() {
		return errors.New("destination must be a regular file")
	}
	tmp, err := os.CreateTemp(filepath.Dir(name), ".lockjaw-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	err = write(tmp, data)
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if !replace {
		// Link creates a new entry atomically, even when two viewers chose the
		// same unused name before either finished rendering.
		return os.Link(tmp.Name(), name)
	}
	return os.Rename(tmp.Name(), name)
}

func deliver(name string, data []byte, err error) int {
	if err == nil {
		err = publish(name, data, true)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "lockjaw: could not deliver output:", report.Text(err.Error()))
		if errors.Is(err, syscall.EPIPE) {
			fmt.Fprintln(os.Stderr, "lockjaw: the reader closed early. Page through findings with --brief --limit 5 --offset 0.")
		}
		return 5
	}
	return 0
}

func jsonOutput(name string, v any) int {
	b, err := json.MarshalIndent(v, "", "  ")
	return deliver(name, append(b, '\n'), err)
}

func export(r model.Report, name string) error {
	format := strings.TrimPrefix(strings.ToLower(filepath.Ext(name)), ".")
	if format == "txt" {
		format = "compact"
	}
	if format != "tsv" && format != "compact" && format != "json" && format != "md" && format != "html" && format != "yaml" && format != "csv" && format != "sarif" {
		return errors.New("use .txt, .tsv, .json, .md, .html, .yaml, .csv or .sarif")
	}
	b, err := report.Render(r, format, "all")
	if err != nil {
		return err
	}
	err = publish(name, b, false)
	if errors.Is(err, os.ErrExist) {
		return errors.New("choose a new path to avoid replacing an existing file")
	}
	return err
}
