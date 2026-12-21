//go:build !android && !ios

package scanservice

func startPlatformBackgroundExecution(string) {}
func stopPlatformBackgroundExecution()        {}
