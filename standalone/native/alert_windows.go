package main

import "syscall"
import "unsafe"

func alert(text string) {
	title, _ := syscall.UTF16PtrFromString("CyberSnipe")
	message, _ := syscall.UTF16PtrFromString(text)
	box := syscall.NewLazyDLL("user32.dll").NewProc("MessageBoxW")
	box.Call(0, uintptr(unsafe.Pointer(message)), uintptr(unsafe.Pointer(title)), 0x10)
}
