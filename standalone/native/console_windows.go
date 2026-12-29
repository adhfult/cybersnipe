//go:build windows

package main

import (
	"os"
	"syscall"
)

var (
	kernel32      = syscall.NewLazyDLL("kernel32.dll")
	attachConsole = kernel32.NewProc("AttachConsole")
)

func validHandle(which int) bool {
	handle, err := syscall.GetStdHandle(which)
	return err == nil && handle != 0 && handle != syscall.InvalidHandle
}

func attachParentConsole() {
	const attachParentProcess = ^uintptr(0)
	attachConsole.Call(attachParentProcess)
	if !validHandle(int(syscall.Stdin)) {
		if file, err := os.OpenFile("CONIN$", os.O_RDWR, 0); err == nil {
			os.Stdin = file
		}
	}
	if !validHandle(int(syscall.Stdout)) {
		if file, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0); err == nil {
			os.Stdout = file
		}
	}
	if !validHandle(int(syscall.Stderr)) {
		if file, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0); err == nil {
			os.Stderr = file
		}
	}
}
