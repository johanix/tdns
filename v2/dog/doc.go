/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

// Package dog is what the dog query tool is built from, for programs that want
// it without the rest of tdns: the DNSSEC chain walk behind +sigchase (Chaser,
// RenderChain) and the lookup of the trust anchors it starts from
// (LoadDefaultTrustAnchors).
//
// It does not depend on the package tdns/v2, which brings the servers and
// their database with it; TestNoServerDependencies holds it to that.
package dog
