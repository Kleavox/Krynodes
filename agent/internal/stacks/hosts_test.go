package stacks

import (
	"context"
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
)

var networkNames = map[string]string{"server-1.kry": "10.88.37.1", "laptop-1.kry": "10.88.37.7"}

func hostsConfig(t *testing.T, text string) map[string]any {
	t.Helper()
	var config map[string]any
	if err := json.Unmarshal([]byte(text), &config); err != nil {
		t.Fatal(err)
	}
	return config
}

func hostsOf(t *testing.T, config map[string]any, service string) map[string]string {
	t.Helper()
	found := map[string]string{}
	raw := asMap(config["services"])[service].(map[string]any)["extra_hosts"]
	switch listed := raw.(type) {
	case map[string]any:
		for host, address := range listed {
			found[host] = address.(string)
		}
	case []any:
		for _, entry := range listed {
			host, address, ok := strings.Cut(entry.(string), ":")
			if !ok {
				host, address, _ = strings.Cut(entry.(string), "=")
			}
			found[host] = address
		}
	default:
		t.Fatalf("service %s lists extra_hosts as %#v", service, raw)
	}
	return found
}

func TestHostsGivesEveryServiceTheNetworkNames(t *testing.T) {
	config := hostsConfig(t, `{"services":{"app":{"image":"nginx:1.27"},"db":{"image":"postgres:16","extra_hosts":[]}}}`)
	if err := Hosts(config, networkNames); err != nil {
		t.Fatal(err)
	}
	for _, service := range []string{"app", "db"} {
		if got := hostsOf(t, config, service); !maps.Equal(got, networkNames) {
			t.Fatalf("%s: %v", service, got)
		}
	}
	if got := asMap(asMap(config["services"])["app"])["extra_hosts"]; !reflect.DeepEqual(got, []any{"laptop-1.kry:10.88.37.7", "server-1.kry:10.88.37.1"}) {
		t.Fatalf("the names are listed in order, in the form compose reads: %#v", got)
	}
}

func TestHostsKeepsTheStacksOwnEntriesAndReplacesItsKryOnes(t *testing.T) {
	want := map[string]string{"db.example.test": "203.0.113.5", "host.docker.internal": "host-gateway", "server-1.kry": "10.88.37.1", "laptop-1.kry": "10.88.37.7"}
	for name, text := range map[string]string{
		"a list with colons": `["host.docker.internal:host-gateway","db.example.test:203.0.113.5","server-1.kry:203.0.113.9","gone.kry:203.0.113.8"]`,
		"a list with equals": `["host.docker.internal=host-gateway","db.example.test=203.0.113.5","server-1.kry=203.0.113.9","Gone.KRY=203.0.113.8"]`,
		"a map":              `{"host.docker.internal":"host-gateway","db.example.test":"203.0.113.5","server-1.kry":"203.0.113.9","gone.kry":"203.0.113.8"}`,
	} {
		config := hostsConfig(t, `{"services":{"app":{"image":"nginx:1.27","extra_hosts":`+text+`}}}`)
		if err := Hosts(config, networkNames); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := hostsOf(t, config, "app"); !maps.Equal(got, want) {
			t.Fatalf("%s: %v", name, got)
		}
	}
}

func TestHostsKeepsAMapEntryThatListsAddresses(t *testing.T) {
	config := hostsConfig(t, `{"services":{"app":{"extra_hosts":{"db.example.test":["203.0.113.5","203.0.113.6"],"server-1.kry":["203.0.113.9"]}}}}`)
	if err := Hosts(config, networkNames); err != nil {
		t.Fatal(err)
	}
	listed := asMap(asMap(config["services"])["app"])["extra_hosts"].(map[string]any)
	if got := listed["db.example.test"]; !reflect.DeepEqual(got, []any{"203.0.113.5", "203.0.113.6"}) {
		t.Fatalf("the stack's own entry changed: %#v", got)
	}
	if listed["server-1.kry"] != "10.88.37.1" || listed["laptop-1.kry"] != "10.88.37.7" || len(listed) != 3 {
		t.Fatalf("%#v", listed)
	}
}

func TestHostsLeavesAServiceThatSharesAnotherNetworkAlone(t *testing.T) {
	for _, mode := range []string{"service:vpn", "container:other", "host", "none"} {
		for _, own := range []string{``, `,"extra_hosts":["db.example.test:203.0.113.5","server-1.kry:203.0.113.9"]`} {
			text := `{"services":{"vpn":{"image":"vpn:1"},"app":{"image":"nginx:1.27","network_mode":"` + mode + `"` + own + `}}}`
			config := hostsConfig(t, text)
			if err := Hosts(config, networkNames); err != nil {
				t.Fatalf("%s: %v", mode, err)
			}
			services := asMap(config["services"])
			if got := hostsOf(t, config, "vpn"); !maps.Equal(got, networkNames) {
				t.Fatalf("%s: vpn %v", mode, got)
			}
			if want := asMap(hostsConfig(t, text)["services"])["app"]; !reflect.DeepEqual(services["app"], want) {
				t.Fatalf("%s: app changed to %#v", mode, services["app"])
			}
		}
	}
	config := hostsConfig(t, `{"services":{"app":{"image":"nginx:1.27","network_mode":"bridge"}}}`)
	if err := Hosts(config, networkNames); err != nil || !maps.Equal(hostsOf(t, config, "app"), networkNames) {
		t.Fatalf("a service on the default bridge takes the names: %v %v", err, config)
	}
}

func TestHostsKeepsTheSeparatorTheStackUses(t *testing.T) {
	config := hostsConfig(t, `{"services":{"app":{"extra_hosts":["db.example.test=203.0.113.5"]}}}`)
	if err := Hosts(config, map[string]string{"server-1.kry": "10.88.37.1"}); err != nil {
		t.Fatal(err)
	}
	if got := asMap(asMap(config["services"])["app"])["extra_hosts"]; !reflect.DeepEqual(got, []any{"db.example.test=203.0.113.5", "server-1.kry=10.88.37.1"}) {
		t.Fatalf("%#v", got)
	}
}

func TestHostsWithNoNamesChangesNothing(t *testing.T) {
	text := `{"services":{"app":{"image":"nginx:1.27","extra_hosts":["server-1.kry:203.0.113.9"]},"db":{"image":"postgres:16"}}}`
	for _, names := range []map[string]string{nil, {}} {
		config := hostsConfig(t, text)
		if err := Hosts(config, names); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(config, hostsConfig(t, text)) {
			t.Fatalf("%v changed the config: %v", names, config)
		}
	}
}

func TestHostsRefusesAShapeComposeDoesNotWrite(t *testing.T) {
	for _, text := range []string{`"db:203.0.113.5"`, `7`, `true`} {
		config := hostsConfig(t, `{"services":{"app":{"extra_hosts":`+text+`}}}`)
		if err := Hosts(config, networkNames); err == nil || !strings.Contains(err.Error(), "service app lists its extra_hosts in a shape compose does not write") {
			t.Fatalf("%s: %v", text, err)
		}
	}
}

func TestPrepareWritesTheNetworkNamesIntoTheRunFile(t *testing.T) {
	for _, access := range []string{"contained", "full"} {
		f := newFake()
		e := testEnv(t, f)
		dir := managed(t, e, saving(access, ""))
		f.config = strings.Replace(plainConfig, `"image":"nginx:1.27"`, `"extra_hosts":["db.example.test:203.0.113.5","server-1.kry:203.0.113.9"],"image":"nginx:1.27"`, 1)
		e.Names = func() map[string]string { return networkNames }
		if err := e.prepare(context.Background(), "web"); err != nil {
			t.Fatalf("%s: %v", access, err)
		}
		written := hostsConfig(t, readText(t, dir+"/"+runFile))
		want := map[string]string{"db.example.test": "203.0.113.5", "server-1.kry": "10.88.37.1", "laptop-1.kry": "10.88.37.7"}
		if got := hostsOf(t, written, "app"); !maps.Equal(got, want) {
			t.Fatalf("%s: %v", access, got)
		}
		if got := slices.Sorted(maps.Keys(asMap(written["services"]))); !slices.Equal(got, []string{"app"}) {
			t.Fatalf("%s: %v", access, got)
		}
	}
}
