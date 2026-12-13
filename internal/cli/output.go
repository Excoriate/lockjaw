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

// Explicit terminal styling never escapes into a file or a pipe.
func (o options) emphasizeHeading(data []byte) []byte {
	_, disabled := os.LookupEnv("NO_COLOR")
	if o.color != "always" || disabled || o.output != "" || !terminal(os.Stdout) || os.Getenv("TERM") == "dumb" {
		return data
	}
	heading, body, ok := strings.Cut(string(data), "\n")
	if !ok || heading == "" {
		return data
	}
	return []byte("\x1b[1;36m" + heading + "\x1b[0m\n" + body)
}

func deliver(name string, data []byte, err error) int {
	return options{output: name, force: true}.save(data, err)
}

func (o options) save(data []byte, err error) int {
	if err == nil {
		err = publish(o.output, data, o.force)
		switch {
		case errors.Is(err, os.ErrExist):
			err = fmt.Errorf("%s already exists. Choose another filename or use --force to replace it", o.output)
		case errors.Is(err, os.ErrNotExist), errors.Is(err, syscall.ENOTDIR):
			err = fmt.Errorf("create the output folder first or choose an existing folder for %s", o.output)
		case errors.Is(err, os.ErrPermission):
			err = fmt.Errorf("choose a writable output folder for %s", o.output)
		}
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

func fileFormat(name string) string {
	switch format := strings.ToLower(filepath.Ext(name)); format {
	case ".txt":
		return "compact"
	case ".yml":
		return "yaml"
	case ".tsv", ".compact", ".json", ".md", ".html", ".yaml", ".csv", ".sarif":
		return format[1:]
	default:
		return ""
	}
}

func export(r model.Report, name string) error {
	format := fileFormat(name)
	if format == "" {
		return errors.New("use .txt, .tsv, .json, .md, .html, .yaml, .csv or .sarif")
	}
	b, err := report.Render(r, format, "all")
	if err != nil {
		return err
	}
	err = publish(name, b, false)
	switch {
	case errors.Is(err, os.ErrExist):
		return errors.New("choose a new path to avoid replacing an existing file")
	case errors.Is(err, os.ErrNotExist), errors.Is(err, syscall.ENOTDIR):
		return errors.New("choose an existing folder or create it first")
	case errors.Is(err, os.ErrPermission):
		return errors.New("choose a folder you can write to")
	default:
		return err
	}
}
