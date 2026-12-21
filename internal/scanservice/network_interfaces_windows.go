//go:build windows

package scanservice

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// platformNetworkInterfaceDetails reads adapter metadata directly from the
// Windows IP Helper API. It does not launch PowerShell, cmd.exe, or any child
// process. The map is keyed by the adapter FriendlyName used by net.Interfaces.
func platformNetworkInterfaceDetails() map[string]networkInterfaceDetails {
	result := make(map[string]networkInterfaceDetails)
	var buffer []byte
	size := uint32(15 * 1024)
	for {
		buffer = make([]byte, size)
		err := windows.GetAdaptersAddresses(
			windows.AF_UNSPEC,
			windows.GAA_FLAG_INCLUDE_PREFIX,
			0,
			(*windows.IpAdapterAddresses)(unsafe.Pointer(&buffer[0])),
			&size,
		)
		if err == nil {
			break
		}
		if err != syscall.ERROR_BUFFER_OVERFLOW || size <= uint32(len(buffer)) {
			return result
		}
	}

	for adapter := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buffer[0])); adapter != nil; adapter = adapter.Next {
		if adapter.OperStatus != windows.IfOperStatusUp {
			continue
		}
		name := windows.UTF16PtrToString(adapter.FriendlyName)
		if name == "" {
			continue
		}
		result[name] = networkInterfaceDetails{
			Description: windows.UTF16PtrToString(adapter.Description),
			IsTunnel:    adapter.IfType == windows.IF_TYPE_TUNNEL,
		}
	}
	return result
}
