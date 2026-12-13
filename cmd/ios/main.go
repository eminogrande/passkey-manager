//go:build cgo && (ios || linux || darwin)

// Build with -buildmode=c-archive. Both entry points take NUL-terminated
// UTF-8 JSON. The caller owns the input and must release the output once.
package main

/*
#include <stdlib.h>
#include <string.h>
*/
import "C"

import (
	"pm/internal/engine"
	"unsafe"
)

//export PMCall
func PMCall(input *C.char) *C.char {
	var request []byte
	if input != nil {
		n := C.strnlen(input, engine.MaxRequest+1)
		if n <= engine.MaxRequest {
			request = C.GoBytes(unsafe.Pointer(input), C.int(n))
			defer clear(request)
		}
	}
	output := engine.Execute(request)
	defer clear(output)
	// Allocate in C memory so no Go pointer outlives this call.
	response := (*C.char)(C.malloc(C.size_t(len(output) + 1)))
	dst := unsafe.Slice((*byte)(unsafe.Pointer(response)), len(output)+1)
	copy(dst, output)
	dst[len(output)] = 0
	return response
}

//export PMFree
func PMFree(response *C.char) {
	if response != nil {
		p := unsafe.Pointer(response)
		clear(unsafe.Slice((*byte)(p), int(C.strlen(response))))
		C.free(p)
	}
}

func main() {}
