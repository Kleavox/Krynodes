package network

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	Interface      = "kry0"
	FirstPort      = 51820
	LastPort       = 51919
	FirstRelayPort = 51920
	LastRelayPort  = 52175
	Keepalive      = 25
	AnswerSeconds  = 180
	maxMembers     = 32
	maxHints       = 32
	laptopKind     = "laptop"
)

var (
	pool        = netip.MustParsePrefix("10.88.0.0/16")
	tunnel6     = netip.MustParsePrefix(pool6)
	thisNetwork = netip.MustParsePrefix("0.0.0.0/8")
	nodeID      = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	blob        = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	sealKey     = regexp.MustCompile(`^[A-Za-z0-9_-]{87}$`)
	ErrLeave    = errors.New("this server is no longer in the private network")
)

type Member struct {
	Node     string            `json:"node"`
	Name     string            `json:"name"`
	Address  string            `json:"address"`
	Key      string            `json:"key"`
	Signer   string            `json:"signer"`
	SealKey  string            `json:"sealKey"`
	Port     int               `json:"port"`
	MTU      *int              `json:"mtu"`
	Endpoint *string           `json:"endpoint"`
	NAT      bool              `json:"nat"`
	PSK      map[string]string `json:"psk"`
	Kind     string            `json:"kind,omitempty"`
	Relay    Relays            `json:"relay,omitempty"`
	Exit     bool              `json:"exit,omitempty"`
	Rekey    bool              `json:"rekey,omitempty"`
	Cut      bool              `json:"cut,omitempty"`
}

type Relays map[string]int

func (r *Relays) UnmarshalJSON(raw []byte) error {
	if string(raw) == "null" {
		return errors.New("relay ports cannot be null")
	}
	var ports map[string]int
	if err := json.Unmarshal(raw, &ports); err != nil {
		return err
	}
	*r = ports
	return nil
}

func (m Member) MarshalJSON() ([]byte, error) {
	type plain Member
	if !m.IsLaptop() {
		return json.Marshal(plain(m))
	}
	relay := m.Relay
	if relay == nil {
		relay = Relays{}
	}
	return json.Marshal(struct {
		plain
		Relay Relays `json:"relay"`
	}{plain(m), relay})
}

type Side struct {
	Node  string `json:"node,omitempty"`
	Group string `json:"group,omitempty"`
}

func (s *Side) UnmarshalJSON(raw []byte) error {
	var fields map[string]*string
	if err := json.Unmarshal(raw, &fields); err != nil || len(fields) != 1 {
		return errors.New("a rule's side is one member or one group")
	}
	node, isNode := fields["node"]
	group, isGroup := fields["group"]
	switch {
	case isNode && node != nil && *node != "":
		*s = Side{Node: *node}
	case isGroup && group != nil && *group != "":
		*s = Side{Group: *group}
	default:
		return errors.New("a rule's side is one member or one group")
	}
	return nil
}

type Ports struct {
	All  bool
	List []string
}

func (p *Ports) UnmarshalJSON(raw []byte) error {
	var text string
	if json.Unmarshal(raw, &text) == nil {
		if text != "all" {
			return errors.New(`ports are "all" or a list`)
		}
		*p = Ports{All: true}
		return nil
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err != nil || list == nil {
		return errors.New(`ports are "all" or a list`)
	}
	*p = Ports{List: list}
	return nil
}

func (p Ports) MarshalJSON() ([]byte, error) {
	if p.All {
		return []byte(`"all"`), nil
	}
	return json.Marshal(p.List)
}

type Rule struct {
	From  Side  `json:"from"`
	To    Side  `json:"to"`
	Ports Ports `json:"ports"`
}

type Document struct {
	V       int      `json:"v"`
	Version int      `json:"version"`
	Range   string   `json:"range"`
	Port    int      `json:"port"`
	MTU     int      `json:"mtu"`
	Deleted bool     `json:"deleted,omitempty"`
	Parent  string   `json:"parent,omitempty"`
	DNS     []string `json:"dns,omitempty"`
	Members []Member `json:"members"`
	Blocked []string `json:"blocked"`
	Allow   []Rule   `json:"allow"`
}

type Applied struct {
	Version int      `json:"version"`
	Blocked []string `json:"blocked"`
	Hash    string   `json:"hash,omitempty"`
}

const (
	maxRules     = 64
	maxRulePorts = 8
	laptopsGroup = "laptops"
	serversGroup = "servers"
)

var (
	hash     = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	portSpan = regexp.MustCompile(`^(\d{1,5})(-(\d{1,5}))?/(tcp|udp)$`)
)

func BodyHash(body []byte) string {
	sum := sha256.Sum256(body)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func Fingerprint(key, signer, sealKey string) string {
	sum := sha256.Sum256([]byte("krynodes-join-v1\n" + key + "\n" + signer + "\n" + sealKey))
	digits := strings.ToUpper(hex.EncodeToString(sum[:8]))
	return digits[0:4] + "-" + digits[4:8] + "-" + digits[8:12] + "-" + digits[12:16]
}

type span struct {
	first, last int
	protocol    string
}

func parseSpan(text string) (span, bool) {
	found := portSpan.FindStringSubmatch(text)
	if found == nil {
		return span{}, false
	}
	first, _ := strconv.Atoi(found[1])
	last := first
	if found[3] != "" {
		last, _ = strconv.Atoi(found[3])
	}
	spelled := strconv.Itoa(first) == found[1] && (found[3] == "" || strconv.Itoa(last) == found[3])
	inside := first >= 1 && last <= 65535 && (found[3] == "" || first < last)
	return span{first, last, found[4]}, spelled && inside
}

func validPorts(ports Ports) bool {
	if ports.All {
		return ports.List == nil
	}
	if len(ports.List) < 1 || len(ports.List) > maxRulePorts {
		return false
	}
	var spans []span
	for _, text := range ports.List {
		next, ok := parseSpan(text)
		if !ok {
			return false
		}
		for _, other := range spans {
			if other.protocol == next.protocol && other.first <= next.last && next.first <= other.last {
				return false
			}
		}
		spans = append(spans, next)
	}
	return true
}

func sideKey(side Side) string {
	if side.Node != "" {
		return "node:" + side.Node
	}
	return "group:" + side.Group
}

func ruleKey(rule Rule) string {
	ports := "all"
	if !rule.Ports.All {
		ports = strings.Join(slices.Sorted(slices.Values(rule.Ports.List)), ",")
	}
	return sideKey(rule.From) + " " + sideKey(rule.To) + " " + ports
}

func validRules(rules []Rule, members []Member) error {
	if rules == nil {
		return errors.New("the network document has no connection rules")
	}
	if len(rules) > maxRules {
		return fmt.Errorf("the network document has more than %d connection rules", maxRules)
	}
	byNode := map[string]Member{}
	for _, member := range members {
		byNode[member.Node] = member
	}
	seen := map[string]bool{}
	for _, rule := range rules {
		from, to := rule.From, rule.To
		if (from.Node == "") == (from.Group == "") || (from.Group != "" && from.Group != laptopsGroup && from.Group != serversGroup) {
			return errors.New("a connection rule's source is not one member or group")
		}
		if (to.Node == "") == (to.Group == "") || (to.Group != "" && to.Group != serversGroup) {
			return errors.New("a connection rule's target is not one server or all servers")
		}
		if _, ok := byNode[from.Node]; from.Node != "" && !ok {
			return errors.New("a connection rule names a source that is not a member")
		}
		if target, ok := byNode[to.Node]; to.Node != "" && (!ok || target.IsLaptop()) {
			return errors.New("a connection rule names a target that is not a server of the network")
		}
		if from.Node != "" && from.Node == to.Node {
			return errors.New("a connection rule goes from a member to itself")
		}
		if !validPorts(rule.Ports) {
			return errors.New("a connection rule's ports are not all or one to eight distinct ports")
		}
		key := ruleKey(rule)
		if seen[key] {
			return errors.New("a connection rule is listed twice")
		}
		seen[key] = true
	}
	return nil
}

func validKey(value string) bool {
	raw, err := base64.StdEncoding.DecodeString(value)
	return err == nil && len(raw) == 32 && base64.StdEncoding.EncodeToString(raw) == value
}

func validPort(port int) bool {
	return port >= FirstPort && port <= LastPort
}

func validMTU(mtu int) bool {
	return mtu >= 1280 && mtu <= 1500
}

func (m Member) IsLaptop() bool {
	return m.Kind == laptopKind
}

func Links(a, b Member) bool {
	return !(a.IsLaptop() && b.IsLaptop())
}

func relayed(member Member) bool {
	return !member.IsLaptop() && member.NAT && !member.Cut
}

func RelayPort(document Document, laptop, nat string) (int, bool) {
	for _, member := range document.Members {
		if member.Node == laptop {
			port, ok := member.Relay[nat]
			return port, ok
		}
	}
	return 0, false
}

type Pair struct {
	Port   int
	Laptop Member
	NAT    Member
}

func Pairs(document Document) []Pair {
	var pairs []Pair
	for _, laptop := range Laptops(document.Members) {
		for _, nat := range document.Members {
			if port, ok := laptop.Relay[nat.Node]; ok && relayed(nat) {
				pairs = append(pairs, Pair{Port: port, Laptop: laptop, NAT: nat})
			}
		}
	}
	return pairs
}

func RelayEndpoint(document Document, hint, laptop, nat string) (string, bool) {
	meeting := slices.IndexFunc(document.Members, func(member Member) bool { return member.Node == hint && MeetingPoint(member) })
	if meeting < 0 {
		fallback := DefaultMeeting(document)
		meeting = slices.IndexFunc(document.Members, func(member Member) bool { return member.Node == fallback && fallback != "" })
	}
	port, ok := RelayPort(document, laptop, nat)
	if meeting < 0 || !ok {
		return "", false
	}
	host, err := netip.ParseAddrPort(*document.Members[meeting].Endpoint)
	if err != nil {
		return "", false
	}
	return netip.AddrPortFrom(host.Addr(), uint16(port)).String(), true
}

func SameEndpoint(a, b string) bool {
	first, err := netip.ParseAddrPort(a)
	if err != nil {
		return false
	}
	second, err := netip.ParseAddrPort(b)
	return err == nil && first.Addr().Unmap() == second.Addr().Unmap() && first.Port() == second.Port()
}

func Laptops(members []Member) []Member {
	var laptops []Member
	for _, member := range members {
		if member.IsLaptop() && !member.Cut {
			laptops = append(laptops, member)
		}
	}
	return laptops
}

func Address6(address string) string {
	parsed, err := netip.ParseAddr(address)
	if err != nil || !parsed.Is4() || !pool.Contains(parsed) {
		return ""
	}
	octets := parsed.As4()
	return netip.AddrFrom16([16]byte{0xfd, 0x88, 0, 0x88, 13: octets[2], 15: octets[3]}).String()
}

func MeetingPoint(member Member) bool {
	return !member.IsLaptop() && !member.NAT && member.Endpoint != nil && !member.Cut
}

func DefaultMeeting(document Document) string {
	found := ""
	for _, member := range document.Members {
		if MeetingPoint(member) && (found == "" || member.Node < found) {
			found = member.Node
		}
	}
	return found
}

type Path struct {
	Node     string
	Endpoint string
}

type Carry struct {
	Port int    `json:"port"`
	A    string `json:"a"`
	B    string `json:"b"`
}

func UsableEndpoint(text string) (netip.AddrPort, bool) {
	endpoint, err := netip.ParseAddrPort(text)
	if err != nil {
		return netip.AddrPort{}, false
	}
	address := endpoint.Addr().Unmap()
	if endpoint.Port() == 0 || address.Zone() != "" || !address.IsGlobalUnicast() || pool.Contains(address) || tunnel6.Contains(address) || thisNetwork.Contains(address) {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(address, endpoint.Port()), true
}

func CheckPaths(document Document, self string, paths []Path) map[string]string {
	kept := map[string]string{}
	me, ok := memberOf(document, self)
	if !ok {
		return kept
	}
	for _, path := range paths {
		peer, ok := memberOf(document, path.Node)
		if _, taken := kept[path.Node]; taken || !ok || peer.Node == self || peer.Cut || !Links(me, peer) {
			continue
		}
		if endpoint, usable := UsableEndpoint(path.Endpoint); usable && len(kept) < maxHints {
			kept[path.Node] = endpoint.String()
		}
	}
	return kept
}

func PathList(paths map[string]string) []Path {
	var list []Path
	for node, endpoint := range paths {
		list = append(list, Path{Node: node, Endpoint: endpoint})
	}
	return list
}

func SignedRelayPorts(document Document) map[int]bool {
	ports := map[int]bool{}
	for _, member := range document.Members {
		for _, port := range member.Relay {
			ports[port] = true
		}
	}
	return ports
}

func CheckCarries(document Document, self string, carries []Carry) []Carry {
	me, ok := memberOf(document, self)
	if !ok || !MeetingPoint(me) {
		return nil
	}
	signed := SignedRelayPorts(document)
	var kept []Carry
	for _, carry := range carries {
		a, hasA := memberOf(document, carry.A)
		b, hasB := memberOf(document, carry.B)
		inside := carry.Port >= FirstRelayPort && carry.Port <= LastRelayPort && !signed[carry.Port]
		between := hasA && hasB && a.Node != b.Node && !a.Cut && !b.Cut && a.Node != self && b.Node != self && Links(a, b)
		if inside && between && !slices.ContainsFunc(kept, func(other Carry) bool { return other.Port == carry.Port }) {
			kept = append(kept, carry)
		}
	}
	slices.SortFunc(kept, func(x, y Carry) int { return x.Port - y.Port })
	return kept[:min(len(kept), maxHints)]
}

func validIPv4(text string) bool {
	address, err := netip.ParseAddr(text)
	return err == nil && address.Is4() && address.String() == text
}

func Parse(raw []byte) (Document, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var document Document
	if err := decoder.Decode(&document); err != nil || decoder.More() || document.V != 1 || document.Version < 1 {
		return Document{}, errors.New("the network document is malformed")
	}
	if !ValidRange(document.Range) {
		return Document{}, fmt.Errorf("the range %q is not a /24 of %s", document.Range, pool)
	}
	network := netip.MustParsePrefix(document.Range)
	if !validPort(document.Port) || !validMTU(document.MTU) || len(document.Members) > maxMembers || len(document.Blocked) > 1000 {
		return Document{}, errors.New("the network document is out of bounds")
	}
	if document.Parent != "" && !hash.MatchString(document.Parent) {
		return Document{}, errors.New("the network document is malformed")
	}
	if document.DNS != nil && (len(document.DNS) < 1 || len(document.DNS) > 2 || slices.ContainsFunc(document.DNS, func(text string) bool { return !validIPv4(text) })) {
		return Document{}, errors.New("the DNS for laptops is not one or two IPv4 addresses")
	}
	for _, key := range document.Blocked {
		if !validKey(key) {
			return Document{}, errors.New("a blocked key is not a WireGuard key")
		}
	}
	nodes := map[string]bool{}
	seen := map[string]bool{}
	for _, member := range document.Members {
		if !nodeID.MatchString(member.Node) || nodes[member.Node] || member.Name == "" || len(member.Name) > 100 {
			return Document{}, errors.New("a member is not named once")
		}
		nodes[member.Node] = true
		address, err := netip.ParseAddr(member.Address)
		if err != nil || !address.Is4() || address.String() != member.Address || !network.Contains(address) || address.As4()[3] == 0 || address.As4()[3] == 255 {
			return Document{}, fmt.Errorf("%s's address %q is not one address inside %s", member.Name, member.Address, document.Range)
		}
		if member.Kind != "" && member.Kind != laptopKind {
			return Document{}, fmt.Errorf("%s's kind %q is not known", member.Name, member.Kind)
		}
		if member.Exit && (member.IsLaptop() || member.NAT) {
			return Document{}, fmt.Errorf("%s cannot be an exit node", member.Name)
		}
		if !validKey(member.Key) || !validKey(member.Signer) {
			return Document{}, fmt.Errorf("%s's keys are not 32 bytes", member.Name)
		}
		if !sealKey.MatchString(member.SealKey) {
			return Document{}, fmt.Errorf("%s's seal key is not one", member.Name)
		}
		if !validPort(member.Port) || (member.MTU != nil && !validMTU(*member.MTU)) {
			return Document{}, fmt.Errorf("%s's port or MTU is out of bounds", member.Name)
		}
		if member.Endpoint != nil {
			if _, err := netip.ParseAddrPort(*member.Endpoint); err != nil {
				return Document{}, fmt.Errorf("%s's endpoint is not an address and port", member.Name)
			}
		}
		if seen[member.Address] || seen[member.Key] {
			return Document{}, fmt.Errorf("%s shares an address or key with another member", member.Name)
		}
		seen[member.Address], seen[member.Key] = true, true
		if slices.Contains(document.Blocked, member.Key) {
			return Document{}, fmt.Errorf("%s's key is blocked", member.Name)
		}
	}
	var behind []string
	for _, member := range document.Members {
		if relayed(member) {
			behind = append(behind, member.Node)
		}
	}
	ports := map[int]bool{}
	for _, member := range document.Members {
		linked := 0
		for _, other := range document.Members {
			if other.Node != member.Node && Links(member, other) {
				linked++
				if _, ok := member.PSK[other.Node]; !ok {
					return Document{}, fmt.Errorf("%s needs a preshared key for %s", member.Name, other.Name)
				}
			}
		}
		if len(member.PSK) != linked {
			return Document{}, fmt.Errorf("%s has a preshared key for someone it does not link with", member.Name)
		}
		for _, sealed := range member.PSK {
			if len(sealed) > 4096 || !blob.MatchString(sealed) {
				return Document{}, fmt.Errorf("%s has a preshared key that is not sealed", member.Name)
			}
		}
		if !member.IsLaptop() {
			if member.Relay != nil {
				return Document{}, fmt.Errorf("%s is not a laptop and has relay ports", member.Name)
			}
			continue
		}
		if member.Relay == nil || len(member.Relay) != len(behind) {
			return Document{}, fmt.Errorf("%s needs one relay port for each server behind NAT", member.Name)
		}
		for _, node := range behind {
			port, ok := member.Relay[node]
			if !ok || port < FirstRelayPort || port > LastRelayPort || ports[port] {
				return Document{}, fmt.Errorf("%s has a relay port that is missing, out of range or shared", member.Name)
			}
			ports[port] = true
		}
	}
	if err := validRules(document.Allow, document.Members); err != nil {
		return Document{}, err
	}
	return document, nil
}

func Accept(document Document, applied Applied, self string, joined bool) (Member, error) {
	if document.Version <= applied.Version {
		return Member{}, fmt.Errorf("version %d is not newer than the applied %d", document.Version, applied.Version)
	}
	if joined && document.Version != applied.Version+1 {
		return Member{}, fmt.Errorf("version %d is not the next one after %d", document.Version, applied.Version)
	}
	if joined && document.Parent != applied.Hash {
		return Member{}, fmt.Errorf("version %d does not follow the version this server applied", document.Version)
	}
	for _, member := range document.Members {
		if !member.Cut && slices.Contains(applied.Blocked, member.Key) {
			return Member{}, fmt.Errorf("%s's key was taken out of the network and cannot come back", member.Name)
		}
	}
	if document.Deleted {
		return Member{}, ErrLeave
	}
	for _, member := range document.Members {
		if member.Node == self {
			return member, nil
		}
	}
	return Member{}, ErrLeave
}

func (a Applied) After(document Document, hash string) Applied {
	blocked := slices.Clone(a.Blocked)
	keys := slices.Clone(document.Blocked)
	for _, member := range document.Members {
		if member.Cut {
			keys = append(keys, member.Key)
		}
	}
	for _, key := range keys {
		if !slices.Contains(blocked, key) {
			blocked = append(blocked, key)
		}
	}
	slices.Sort(blocked)
	return Applied{Version: document.Version, Blocked: blocked, Hash: hash}
}
