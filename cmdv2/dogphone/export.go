/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package main

/*
#include <stdint.h>
#include <stdlib.h>
*/
import "C"

import (
	"encoding/json"
	"unsafe"

	"github.com/johanix/tdns/v2/dog"
	"github.com/johanix/tdns/v2/dog/dogjson"
)

// The includes above end up in the header the app imports. The strings the
// functions return are the caller's, to give to DogFree.

// DogNew gives the id of a run to come, so that it can be cancelled from the
// moment the caller has decided on it.
//
//export DogNew
func DogNew() C.uint64_t { return C.uint64_t(runs.new()) }

// DogRun runs the request, a JSON Request, and returns a JSON Response. It
// returns when the run has ended, and the id is then used up.
//
//export DogRun
func DogRun(id C.uint64_t, request *C.char) *C.char {
	return toC(runs.run(uint64(id), []byte(C.GoString(request)), systemResolvers()))
}

// DogCancel stops the run with the id, if it has not ended.
//
//export DogCancel
func DogCancel(id C.uint64_t) { runs.cancel(uint64(id)) }

// DogTypes returns the record types dog knows, as a JSON list of names.
//
//export DogTypes
func DogTypes() *C.char { return toC(dog.TypeNames()) }

// DogSystemResolvers returns the addresses of the resolvers the system uses,
// as a JSON list.
//
//export DogSystemResolvers
func DogSystemResolvers() *C.char { return toC(systemResolvers()) }

//export DogFree
func DogFree(s *C.char) { C.free(unsafe.Pointer(s)) }

func toC(v any) *C.char {
	b, err := json.Marshal(v)
	if err != nil {
		b, _ = json.Marshal(dogjson.Response{Error: err.Error()})
	}
	return C.CString(string(b))
}
