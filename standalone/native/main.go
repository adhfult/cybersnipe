// CyberSnipe beta launcher. Each launch uses its own private, disposable runtime.
package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	_ "embed"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

//go:embed payload.zip
var payload []byte

var expectedDigest string // set by tools.build_native

// The offline cases CLI needs no desktop, workspace or external integration files.
func caseMember(name string) bool {
	switch name {
	case "desktop.py", "src/bounty_hunter/__init__.py", "src/bounty_hunter/local_cases.py",
		"src/bounty_hunter/case_projects.py", "src/bounty_hunter/case_cli.py":
		return true
	}
	if !strings.HasPrefix(name, "python/") {
		return false
	}
	for _, prefix := range []string{"python/lib/tcl", "python/lib/tk", "python/lib/libtcl",
		"python/lib/libtk", "python/tcl/", "python/DLLs/tcl", "python/DLLs/tk"} {
		if strings.HasPrefix(name, prefix) {
			return false
		}
	}
	return true
}

func extract(dir string, casesOnly bool) error {
	if fmt.Sprintf("%x", sha256.Sum256(payload)) != expectedDigest {
		return fmt.Errorf("unexpected bundle digest")
	}
	bundle, err := zip.NewReader(bytes.NewReader(payload), int64(len(payload)))
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	made := map[string]bool{".": true}
	for _, entry := range bundle.File {
		name, err := filepath.Localize(entry.Name)
		if err != nil || !entry.Mode().IsRegular() {
			return fmt.Errorf("invalid runtime member")
		}
		if casesOnly && !caseMember(entry.Name) {
			continue
		}
		if parent := filepath.Dir(name); !made[parent] {
			if err := root.MkdirAll(parent, 0700); err != nil {
				return err
			}
			made[parent] = true
		}
		if err := copyFile(root, entry, name); err != nil {
			return err
		}
	}
	return nil
}

func copyFile(root *os.Root, entry *zip.File, name string) error {
	src, err := entry.Open()
	if err != nil {
		return err
	}
	defer src.Close()
	mode := os.FileMode(0600)
	if entry.Name == "python/bin/python3.13" || entry.Name == "python/pythonw.exe" ||
		strings.HasPrefix(entry.Name, "bin/") || strings.HasSuffix(strings.ToLower(entry.Name), ".exe") {
		mode = 0700
	}
	dst, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, err = io.Copy(dst, src)
	closeErr := dst.Close()
	if err != nil {
		return err
	}
	return closeErr
}

func run(cli, check bool, args []string) (int, error) {
	if cli || check {
		attachParentConsole()
	}
	dir, err := os.MkdirTemp("", "CyberSnipe-")
	if err != nil {
		return 1, err
	}
	defer os.RemoveAll(dir)
	dir, err = filepath.Abs(dir)
	if err != nil {
		return 1, err
	}
	casesOnly := cli && len(args) > 0 && args[0] == "cases"
	if err := extract(dir, casesOnly); err != nil {
		return 1, err
	}
	exe, tcl, tk := "bin/python3.13", "lib/tcl9.0", "lib/tk9.0"
	if runtime.GOOS == "windows" {
		exe, tcl, tk = "pythonw.exe", "tcl/tcl8.6", "tcl/tk8.6"
	}
	python := filepath.Join(dir, "python")
	argv := []string{"-I", "-S", "-B", filepath.Join(dir, "desktop.py")}
	if check {
		argv = append(argv, "--self-test")
	}
	if cli {
		argv = append(argv, args...)
	}
	cmd := exec.Command(filepath.Join(python, exe), argv...)
	if !cli {
		cmd.Dir = dir
	}
	if cli || check {
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
	}
	bundledBin := filepath.Join(dir, "bin")
	var existingPath []string
	for _, pair := range os.Environ() {
		key, value, _ := strings.Cut(pair, "=")
		upper := strings.ToUpper(key)
		if strings.HasPrefix(upper, "FONTCONFIG_") || strings.HasPrefix(upper, "TCL") || strings.HasPrefix(upper, "TK_") || strings.HasPrefix(upper, "PYTHON") {
			continue
		}
		if upper == "PATH" {
			if value != "" {
				existingPath = append(existingPath, value)
			}
			continue
		}
		cmd.Env = append(cmd.Env, pair)
	}
	dedupeKey := func(value string) string {
		if runtime.GOOS == "windows" {
			return strings.ToLower(value)
		}
		return value
	}
	pathParts := []string{bundledBin}
	seenPath := map[string]bool{dedupeKey(bundledBin): true}
	for _, value := range existingPath {
		for _, part := range filepath.SplitList(value) {
			if part == "" {
				continue
			}
			key := dedupeKey(part)
			if seenPath[key] {
				continue
			}
			seenPath[key] = true
			pathParts = append(pathParts, part)
		}
	}
	childPath := strings.Join(pathParts, string(os.PathListSeparator))
	packagedPath := filepath.Join(dir, "vendor") + string(os.PathListSeparator) + filepath.Join(dir, "src") + string(os.PathListSeparator) + dir
	cmd.Env = append(cmd.Env,
		"TCL_LIBRARY="+filepath.Join(python, tcl),
		"TK_LIBRARY="+filepath.Join(python, tk),
		"PYTHONPATH="+packagedPath,
		"CYBERSNIPE_BUNDLED_BIN="+bundledBin,
		"PATH="+childPath,
	)
	bundledChromium := filepath.Join(dir, "browser", "chrome-headless-shell", "chrome-headless-shell.exe")
	if info, statErr := os.Lstat(bundledChromium); statErr == nil && info.Mode().IsRegular() {
		cmd.Env = append(cmd.Env, "CYBERSNIPE_BUNDLED_CHROMIUM="+bundledChromium)
	}
	if runtime.GOOS == "linux" {
		cmd.Env = append(cmd.Env, "FONTCONFIG_FILE="+filepath.Join(dir, "fonts.conf"))
	}
	err = cmd.Run()
	if err == nil {
		return 0, nil
	}
	if exitErr, ok := err.(*exec.ExitError); ok {
		if casesOnly && exitErr.ExitCode() > 0 {
			return exitErr.ExitCode(), nil
		}
		return exitErr.ExitCode(), err
	}
	return 1, err
}

func main() {
	args := os.Args[1:]
	cli := false
	check := false
	gui := false
	switch {
	case len(args) == 0 || (len(args) == 1 && args[0] == "--gui"):
		gui = true
	case len(args) == 1 && args[0] == "--self-test":
		check = true
	default:
		cli = true
	}
	code, err := run(cli, check, args)
	if err != nil {
		if gui {
			alert("CyberSnipe could not start. Check free space, temporary folder access and the download checksum. Use the build for this computer.")
		} else {
			fmt.Fprintln(os.Stderr, err)
		}
		if code == 0 {
			code = 1
		}
		os.Exit(code)
	}
	if code != 0 {
		os.Exit(code)
	}
}
