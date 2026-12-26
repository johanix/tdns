/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <resolv.h>
#include <string.h>
#include <sys/socket.h>

#include "resolver.h"

int dog_system_resolvers(char (*addrs)[DOG_ADDR_LEN])
{
	struct __res_state state;
	union res_sockaddr_union servers[DOG_MAX_RESOLVERS];
	int i, n, found = 0;

	memset(&state, 0, sizeof(state));
	if (res_ninit(&state) != 0)
		return 0;
	memset(servers, 0, sizeof(servers));
	n = res_getservers(&state, servers, DOG_MAX_RESOLVERS);
	for (i = 0; i < n; i++) {
		const struct sockaddr *sa = (const struct sockaddr *)&servers[i];

		if (getnameinfo(sa, sa->sa_len, addrs[found], DOG_ADDR_LEN,
		    NULL, 0, NI_NUMERICHOST) == 0)
			found++;
	}
	res_ndestroy(&state);
	return found;
}
