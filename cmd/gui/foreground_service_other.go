//go:build !android

package main

// 非 Android 平台不需要 Android 前台服务。
func startScanForegroundService() {}
func stopScanForegroundService()  {}
