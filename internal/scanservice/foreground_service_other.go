//go:build !android

package scanservice

// Desktop and iOS builds do not use the Android foreground service.
func startForegroundService() {}
func stopForegroundService()  {}
