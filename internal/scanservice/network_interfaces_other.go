//go:build !windows

package scanservice

func platformNetworkInterfaceDetails() map[string]networkInterfaceDetails { return nil }
