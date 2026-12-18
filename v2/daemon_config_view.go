/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */

package tdns

import (
	"fmt"
	"os"
	"strings"

	"github.com/mitchellh/mapstructure"
	"gopkg.in/yaml.v3"
)

// DaemonConfigView is the part of a daemon config that tdns-cli reads to
// address the daemon and to start it: its service: block (service.name,
// service.binary), its apiserver: block and its listeners:, typed as the
// daemon has them. ReadDaemonConfigView fills it.
type DaemonConfigView struct {
	Service   ServiceConf
	ApiServer ApiServerConf
	Listeners ListenersConf `yaml:"listeners"`
	// HasImrEngine says the config has an imrengine: block: with no
	// service.name, that is a tdns-imr config. Only that it is there is
	// read, not what it holds.
	HasImrEngine bool `yaml:"-"`
}

// ReadDaemonConfigView reads the daemon config cfgfile for tdns-cli, as the
// daemon reads it at start, but only the sections DaemonConfigView has:
// YAML (yaml.v3), with its include: files followed (processConfigFile),
// then a typed decode with the daemon's own tag and hooks
// (configDecodeHook): no viper (Johan, 2026-12-17: viper goes from tdns),
// and a value the daemon would not read as given does not read here
// either, nor a config the daemon refuses for a key that moved
// (rejectOldSchema): restart checks the config with this reader before it
// stops the running daemon. The other sections are not decoded: a fault in a zone or a
// policy is not this reader's to find (config check, and the daemon, find
// it), and keys only another daemon's config type knows (a tdns-mp
// daemon's) are not unknown here.
//
// mainOnly reads the main file alone, without its include: files: for a
// caller that still wants the apiserver: block of a config whose include:
// files cannot be read, which is rarely in one. The apiserver: socket and
// access file are taken as the daemon works them out from cfgfile
// (ApiSocketPath, ApiAccessFilePath); its certificate is left as written.
func ReadDaemonConfigView(cfgfile string, mainOnly bool) (*DaemonConfigView, error) {
	var m map[string]interface{}
	if mainOnly {
		data, err := os.ReadFile(cfgfile)
		if err != nil {
			return nil, fmt.Errorf("error reading file %s: %w", cfgfile, err)
		}
		if err := yaml.Unmarshal(data, &m); err != nil {
			return nil, fmt.Errorf("%s: %w", cfgfile, err)
		}
		for k := range m {
			if strings.EqualFold(k, "include") {
				delete(m, k)
			}
		}
	} else {
		var err error
		if m, _, err = LoadRawConfigMap(cfgfile); err != nil {
			return nil, err
		}
	}
	if err := rejectOldSchema(m); err != nil {
		return nil, fmt.Errorf("%s: %w", cfgfile, err)
	}
	view := &DaemonConfigView{}
	decoder, err := mapstructure.NewDecoder(&mapstructure.DecoderConfig{
		TagName:    "yaml",
		Result:     view,
		DecodeHook: configDecodeHook(),
	})
	if err != nil {
		return nil, fmt.Errorf("error creating decoder: %v", err)
	}
	if err := decoder.Decode(m); err != nil {
		return nil, fmt.Errorf("%s: error decoding config: %v", cfgfile, err)
	}
	_, view.HasImrEngine = foldLookup(m, "imrengine")
	view.ApiServer.Socket = ApiSocketPath(view.ApiServer.Socket, cfgfile)
	view.ApiServer.AccessFile = ApiAccessFilePath(view.ApiServer.AccessFile, cfgfile)
	return view, nil
}
