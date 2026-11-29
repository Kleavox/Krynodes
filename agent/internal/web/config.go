package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"

	"github.com/Kleavox/krynodes/agent/internal/safefile"
)

const (
	containerUser = 65532
	firstGate     = 20100
	maxGates      = 64
	maxState      = 1 << 20
)

var chown = os.Lchown

type address struct {
	Project   string   `json:"project"`
	Service   string   `json:"service"`
	Container string   `json:"container"`
	Network   string   `json:"network"`
	IP        string   `json:"ip"`
	Port      int      `json:"port"`
	Mode      string   `json:"mode"`
	Team      string   `json:"team,omitempty"`
	Aud       string   `json:"aud,omitempty"`
	Emails    []string `json:"emails,omitempty"`
}

type state struct {
	Tunnel    string             `json:"tunnel"`
	Account   string             `json:"account"`
	Edge      string             `json:"edge,omitempty"`
	Addresses map[string]address `json:"addresses"`
}

type access struct {
	Required bool     `json:"required"`
	TeamName string   `json:"teamName"`
	AudTag   []string `json:"audTag"`
}

type origin struct {
	Access access `json:"access"`
}

type rule struct {
	Hostname      string  `json:"hostname,omitempty"`
	Service       string  `json:"service"`
	OriginRequest *origin `json:"originRequest,omitempty"`
}

type tunnelConfig struct {
	Tunnel      string `json:"tunnel"`
	Credentials string `json:"credentials-file"`
	Ingress     []rule `json:"ingress"`
}

type listen struct {
	Port   int      `json:"port"`
	Host   string   `json:"host"`
	Target string   `json:"target"`
	Mode   string   `json:"mode"`
	Team   string   `json:"team,omitempty"`
	Aud    string   `json:"aud,omitempty"`
	Emails []string `json:"emails,omitempty"`
}

type gateConfig struct {
	Edge   string   `json:"edge"`
	Listen []listen `json:"listen"`
}

func (s state) hosts() []string { return slices.Sorted(maps.Keys(s.Addresses)) }

func render(s state) ([]byte, []byte, error) {
	config := tunnelConfig{Tunnel: s.Tunnel, Credentials: "/etc/cloudflared/credentials.json", Ingress: []rule{}}
	gate := gateConfig{Edge: s.Edge, Listen: []listen{}}
	for _, host := range s.hosts() {
		entry := s.Addresses[host]
		if len(gate.Listen) == maxGates {
			return nil, nil, fmt.Errorf("this server holds at most %d web addresses", maxGates)
		}
		port := firstGate + len(gate.Listen)
		door := listen{Port: port, Host: host, Mode: entry.Mode}
		if ip, err := netip.ParseAddr(entry.IP); err == nil && ip.Is4() {
			door.Target = fmt.Sprintf("http://%s:%d", ip, entry.Port)
		}
		through := rule{Hostname: host, Service: fmt.Sprintf("http://%s:%d", gateName, port)}
		switch entry.Mode {
		case "everyone":
		case "allow":
			door.Team, door.Aud, door.Emails = entry.Team, entry.Aud, entry.Emails
			through.OriginRequest = &origin{Access: access{Required: true, TeamName: entry.Team, AudTag: []string{entry.Aud}}}
		default:
			return nil, nil, fmt.Errorf("%s has no mode Krynodes knows", host)
		}
		gate.Listen = append(gate.Listen, door)
		config.Ingress = append(config.Ingress, through)
	}
	config.Ingress = append(config.Ingress, rule{Service: "http_status:404"})
	tunnel, err := json.Marshal(config)
	if err != nil {
		return nil, nil, err
	}
	gated, err := json.Marshal(gate)
	return tunnel, gated, err
}

func build(dir string, config, gate, credentials []byte) error {
	wipe(dir)
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	for _, file := range []struct {
		name string
		body []byte
	}{{"config.yml", config}, {"credentials.json", credentials}, {"gate.json", gate}} {
		path := filepath.Join(dir, file.name)
		if err := safefile.Write(path, file.body, 0o400); err != nil {
			return err
		}
		if err := chown(path, containerUser, containerUser); err != nil {
			return err
		}
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		return err
	}
	return chown(dir, containerUser, containerUser)
}

func wipe(dir string) {
	os.Chmod(dir, 0o700)
	os.RemoveAll(dir)
}

func load(path string) (state, error) {
	var s state
	raw, err := safefile.Read(path, maxState)
	if errors.Is(err, os.ErrNotExist) {
		return state{Addresses: map[string]address{}}, nil
	}
	if err == nil {
		err = json.Unmarshal(raw, &s)
	}
	if s.Addresses == nil {
		s.Addresses = map[string]address{}
	}
	return s, err
}

func save(path string, s state) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return safefile.Write(path, raw, 0o600)
}
