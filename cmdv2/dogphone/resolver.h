/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

#define DOG_MAX_RESOLVERS 8
#define DOG_ADDR_LEN 64

/* Writes the addresses of the system's resolvers and returns their number. */
int dog_system_resolvers(char (*addrs)[DOG_ADDR_LEN]);
