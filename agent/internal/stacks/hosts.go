package stacks

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

func Hosts(config map[string]any, names map[string]string) error {
	if len(names) == 0 {
		return nil
	}
	services := asMap(config["services"])
	for _, name := range sortedKeys(services) {
		service := asMap(services[name])
		if service == nil || sharesNetwork(service) {
			continue
		}
		switch listed := service["extra_hosts"].(type) {
		case nil:
			service["extra_hosts"] = hostList(nil, names)
		case []any:
			service["extra_hosts"] = hostList(listed, names)
		case map[string]any:
			maps.DeleteFunc(listed, func(host string, _ any) bool { return isKry(host) })
			for host, address := range names {
				listed[host] = address
			}
		default:
			return fmt.Errorf("service %s lists its extra_hosts in a shape compose does not write", name)
		}
	}
	return nil
}

func sharesNetwork(service map[string]any) bool {
	mode := asText(service["network_mode"])
	return mode == "host" || mode == "none" || strings.HasPrefix(mode, "service:") || strings.HasPrefix(mode, "container:")
}

func hostList(listed []any, names map[string]string) []any {
	kept := make([]any, 0, len(listed)+len(names))
	separator := ":"
	for _, entry := range listed {
		text, _ := entry.(string)
		if cut := strings.IndexAny(text, ":="); cut >= 0 && text[cut] == '=' {
			separator = "="
		}
		if !isKry(entryHost(text)) {
			kept = append(kept, entry)
		}
	}
	for _, host := range slices.Sorted(maps.Keys(names)) {
		kept = append(kept, host+separator+names[host])
	}
	return kept
}

func entryHost(entry string) string {
	if cut := strings.IndexAny(entry, ":="); cut >= 0 {
		return entry[:cut]
	}
	return entry
}

func isKry(host string) bool {
	return strings.HasSuffix(strings.ToLower(host), ".kry")
}
