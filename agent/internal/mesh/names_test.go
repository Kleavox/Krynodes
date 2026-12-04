package mesh

import (
	"bytes"
	"log"
	"maps"
	"os"
	"strings"
	"testing"

	"github.com/Kleavox/krynodes/agent/internal/network"
)

func TestNamesListsEveryLiveMemberAndSkipsCut(t *testing.T) {
	m, _ := networkMesh(t)
	if names := m.Names(); names == nil || len(names) != 0 {
		t.Fatalf("a server that never joined has names %v", names)
	}
	document, _ := joined(t, m)
	document.Members = append(document.Members, network.Member{Node: laptopNode, Name: "Laptop 1", Address: "10.88.0.7", Kind: "laptop"})
	document.Members[0].Cut = true
	current, _ := m.load()
	current.Document = &document
	current.Announced = map[string]string{laptopNode: "bmV3"}
	if err := m.save(current); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"server-1.kry": "10.88.0.2", "laptop-1.kry": "10.88.0.7"}
	if got := m.Names(); !maps.Equal(got, want) {
		t.Fatalf("names %v, want %v", got, want)
	}
	current.Joined = false
	if err := m.save(current); err != nil {
		t.Fatal(err)
	}
	if got := m.Names(); got == nil || len(got) != 0 {
		t.Fatalf("a server that left still has names %v", got)
	}
}

func TestNamesSaysWhyAnUnreadableRecordGivesNone(t *testing.T) {
	m, _ := networkMesh(t)
	joined(t, m)
	if err := os.WriteFile(m.statePath(), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	if got := m.Names(); got == nil || len(got) != 0 {
		t.Fatalf("an unreadable record has names %v", got)
	}
	if !strings.Contains(logged.String(), "private network: the names cannot be read: network.json is unreadable") {
		t.Fatalf("log %q", logged.String())
	}
}
