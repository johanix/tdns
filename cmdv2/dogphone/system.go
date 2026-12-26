/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package main

/*
#cgo LDFLAGS: -lresolv
#include "resolver.h"
*/
import "C"

// systemResolvers asks libresolv: an iOS app has no /etc/resolv.conf to read.
func systemResolvers() []string {
	var addrs [C.DOG_MAX_RESOLVERS][C.DOG_ADDR_LEN]C.char
	n := int(C.dog_system_resolvers(&addrs[0]))
	list := []string{}
	for i := range n {
		list = append(list, C.GoString(&addrs[i][0]))
	}
	return list
}
