/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package imr

// loadConfiguredTrustAnchors reads the configured trust anchors, once, and
// puts them in force without touching the network (installTrustAnchors). New
// calls it before priming, so the root that priming fetches is validated
// against the anchor instead of against nothing. Start activates what it read
// once the cache is primed (activateTrustAnchors).
func (imr *Imr) loadConfiguredTrustAnchors(ic Config) {
	if imr == nil || imr.Cache == nil {
		return
	}
	imr.anchors, imr.anchorsErr = imr.parseTrustAnchorsFromConfig(ic)
	if imr.anchorsErr != nil {
		// activateTrustAnchors fails on the same error and reports it.
		imr.lgImr().Debug("trust anchors not loaded before priming", "err", imr.anchorsErr)
		return
	}
	imr.installTrustAnchors(imr.anchors)
}
