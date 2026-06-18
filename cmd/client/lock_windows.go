//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

var kernel32 = syscall.NewLazyDLL("kernel32.dll")
var createMutex = kernel32.NewProc("CreateMutexW")

var mutexHandle uintptr

func acquireLock() (*os.File, error) {
	cfgDir, _ := os.UserConfigDir()
	lockPath := filepath.Join(cfgDir, "vaultSync", "vaultsync.lock")
	os.MkdirAll(filepath.Dir(lockPath), 0700)

	name, _ := syscall.UTF16PtrFromString("Local\\vaultSync_instance_lock")
	h, _, err := createMutex.Call(0, 0, uintptr(unsafe.Pointer(name)))
	if h == 0 {
		return nil, fmt.Errorf("another instance of vaultSync is already running")
	}
	// ERROR_ALREADY_EXISTS = 183
	if err.(syscall.Errno) == 183 {
		return nil, fmt.Errorf("another instance of vaultSync is already running")
	}
	mutexHandle = h

	// Return a dummy file handle to satisfy the interface
	f, _ := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	return f, nil
}