package umirayxray

import (
	"encoding/json"
	"errors"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
)

type sessionPlan struct {
	targets   map[string]string
	groupTags map[string]string
	block     string
}

func sessionPrefix(generation int64) string {
	return "umiray." + strconv.FormatInt(generation, 10) + "."
}

// prepare accepts the final configuration composed by VpnService. The caller
// checks imported profiles before composing it, including referenced files and
// routing features. The bridge owns process environment and native listeners.
func prepare(config, dir string, generation int64) (string, sessionPlan, error) {
	var plan sessionPlan
	var root map[string]json.RawMessage
	// A verified 6 MiB AdBlock list is emitted for routing and both DNS paths.
	if !filepath.IsAbs(dir) || len(config) > 24<<20 || json.Unmarshal([]byte(config), &root) != nil || root == nil {
		return "", plan, errors.New("invalid Xray config or assets directory")
	}
	for key := range root {
		switch strings.ToLower(key) {
		case "env", "api", "metrics":
			return "", plan, errors.New("Xray process configuration is reserved")
		case "log":
			delete(root, key)
		}
		// Avoid differently cased duplicates of keys the bridge inspects.
		if key != strings.ToLower(key) {
			switch strings.ToLower(key) {
			case "inbounds", "outbounds", "routing":
				return "", plan, errors.New("invalid Xray config key")
			}
		}
	}
	root["log"] = json.RawMessage(`{"access":"none","error":"none","loglevel":"none"}`)

	var inbounds []struct {
		Protocol string
		Listen   string
		Settings struct {
			AutoOutboundsInterface string
			AutoSystemRoutingTable []string
		}
	}
	if err := decode(root["inbounds"], &inbounds); err != nil {
		return "", plan, err
	}
	tuns := 0
	for _, inbound := range inbounds {
		if strings.EqualFold(inbound.Protocol, "tun") {
			tuns++
			if inbound.Settings.AutoOutboundsInterface != "" || len(inbound.Settings.AutoSystemRoutingTable) != 0 {
				return "", plan, errors.New("Xray TUN network binding is reserved")
			}
			continue
		}
		ip, err := netip.ParseAddr(inbound.Listen)
		if err != nil || !ip.IsLoopback() {
			return "", plan, errors.New("Xray listener must use a loopback address")
		}
	}
	if tuns > 1 || (generation > 0 && tuns != 1) {
		return "", plan, errors.New("invalid Xray TUN count")
	}

	plan, err := managedPlan(root, generation)
	if err != nil {
		return "", plan, err
	}
	data, err := json.Marshal(root)
	if err != nil {
		return "", plan, errors.New("invalid Xray config")
	}
	return string(data), plan, nil
}

func decode(value json.RawMessage, target any) error {
	if value != nil && json.Unmarshal(value, target) != nil {
		return errors.New("invalid Xray config section")
	}
	return nil
}

func managedPlan(root map[string]json.RawMessage, generation int64) (sessionPlan, error) {
	var plan sessionPlan
	var routing map[string]json.RawMessage
	if err := decode(root["routing"], &routing); err != nil {
		return plan, err
	}
	var groups []map[string]json.RawMessage
	if err := decode(routing["balancers"], &groups); err != nil {
		return plan, err
	}
	plan.groupTags = make(map[string]string, 2)
	var sessionID string
	if generation > 0 {
		sessionID = strconv.FormatInt(generation, 10)
	}
	for _, group := range groups {
		var tag string
		if err := decode(group["tag"], &tag); err != nil {
			return plan, err
		}
		id, name, managed := managedGroup(tag)
		if !managed {
			continue
		}
		if sessionID == "" {
			sessionID = id
		}
		if id != sessionID {
			return plan, errors.New("Xray Smart group belongs to another session")
		}
		if plan.groupTags[name] != "" {
			return plan, errors.New("duplicate Xray Smart group")
		}
		var selectors []string
		if err := decode(group["selector"], &selectors); err != nil ||
			len(selectors) != 1 || selectors[0] != "umiray."+sessionID+".node." {
			return plan, errors.New("invalid Xray Smart selector")
		}
		plan.groupTags[name] = tag
		// These two groups are always driven by overrides. The random strategy
		// rejects fallbackTag without an observer, even before any traffic.
		delete(group, "fallbackTag")
	}
	if len(plan.groupTags) == 0 {
		return plan, nil
	}

	var outbounds []struct{ Tag, Protocol string }
	if err := decode(root["outbounds"], &outbounds); err != nil {
		return plan, err
	}
	plan.targets = make(map[string]string)
	for _, outbound := range outbounds {
		if outbound.Tag == "umiray.block" && strings.EqualFold(outbound.Protocol, "blackhole") {
			plan.block = outbound.Tag
		}
		suffix, ok := strings.CutPrefix(outbound.Tag, "umiray."+sessionID+".node.")
		if ok && suffix != "" {
			plan.targets["node_"+suffix] = outbound.Tag
		}
	}
	if len(plan.groupTags) != 2 || len(plan.targets) == 0 || plan.block == "" {
		return plan, errors.New("incomplete Xray Smart configuration")
	}
	routing["balancers"], _ = json.Marshal(groups)
	root["routing"], _ = json.Marshal(routing)
	return plan, nil
}

func managedGroup(tag string) (id, name string, managed bool) {
	rest, found := strings.CutPrefix(tag, "umiray.")
	if !found {
		return "", "", false
	}
	id, name, found = strings.Cut(rest, ".")
	if !found || (name != "live" && name != "probe") {
		return "", "", false
	}
	generation, err := strconv.ParseInt(id, 10, 64)
	return id, name, id == "SESSION" || (err == nil && generation > 0 && id == strconv.FormatInt(generation, 10))
}
