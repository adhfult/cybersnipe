// CyberSnipe desktop beta. Each launch uses its own private, disposable runtime.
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

func extract(dir string) error {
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
	if entry.Name == "python/bin/python3.13" || entry.Name == "python/pythonw.exe" {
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

func start(check bool) error {
	dir, err := os.MkdirTemp("", "CyberSnipe-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	dir, err = filepath.Abs(dir)
	if err != nil {
		return err
	}
	if err := extract(dir); err != nil {
		return err
	}
	exe, tcl, tk := "bin/python3.13", "lib/tcl9.0", "lib/tk9.0"
	if runtime.GOOS == "windows" {
		exe, tcl, tk = "pythonw.exe", "tcl/tcl8.6", "tcl/tk8.6"
	}
	python := filepath.Join(dir, "python")
	cmd := exec.Command(filepath.Join(python, exe), "-I", "-S", "-B", filepath.Join(dir, "desktop.py"))
	cmd.Dir = dir
	if check {
		cmd.Args = append(cmd.Args, "--self-test")
	}
	for _, pair := range os.Environ() {
		key, _, _ := strings.Cut(strings.ToUpper(pair), "=")
		if strings.HasPrefix(key, "FONTCONFIG_") || strings.HasPrefix(key, "TCL") || strings.HasPrefix(key, "TK_") || strings.HasPrefix(key, "PYTHON") ||
			strings.HasPrefix(key, "BOUNTY_") || strings.HasPrefix(key, "HERMES_") {
			continue
		}
		cmd.Env = append(cmd.Env, pair)
	}
	cmd.Env = append(cmd.Env, "TCL_LIBRARY="+filepath.Join(python, tcl), "TK_LIBRARY="+filepath.Join(python, tk))
	if runtime.GOOS == "linux" {
		cmd.Env = append(cmd.Env, "FONTCONFIG_FILE="+filepath.Join(dir, "fonts.conf"))
	}
	return cmd.Run()
}

func main() {
	check := len(os.Args) == 2 && os.Args[1] == "--self-test"
	if err := start(check); err != nil {
		if !check {
			alert("CyberSnipe could not start. Check free space, temporary folder access and the download checksum. Use the build for this computer.")
		}
		os.Exit(1)
	}
}
