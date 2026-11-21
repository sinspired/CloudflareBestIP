//go:build android

package engine

/*
#include <sys/system_properties.h>
#include <stdlib.h>
*/
import "C"

import (
	"time"
	_ "time/tzdata"
	"unsafe"
)

// Android does not consistently expose its system zone through the usual
// zoneinfo paths. Read the platform property before the engine handles time.
func init() {
	name := C.CString("persist.sys.timezone")
	defer C.free(unsafe.Pointer(name))

	var value [128]C.char
	n := C.__system_property_get(name, &value[0])
	if n <= 0 {
		return
	}
	zone := C.GoStringN(&value[0], n)
	if loc, err := time.LoadLocation(zone); err == nil {
		time.Local = loc
	}
}
