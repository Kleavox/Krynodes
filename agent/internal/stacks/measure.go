package stacks

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/Kleavox/krynodes/agent/internal/move"
	"github.com/Kleavox/krynodes/agent/internal/trust"
)

const (
	maxRefusal      = 1000
	maxImages       = 64
	volumeFormat    = "{{.Name}}\t{{.Driver}}\t{{json .Options}}\t{{index .Labels \"com.docker.compose.project\"}}\t{{.Mountpoint}}"
	containerFormat = "{{.Name}}\t{{index .Config.Labels \"com.docker.compose.service\"}}\t{{.Image}}\t{{.HostConfig.RestartPolicy.Name}}\t{{.HostConfig.RestartPolicy.MaximumRetryCount}}\t{{json .Mounts}}"
	pictureFormat   = "{{json .RepoDigests}}\t{{.Os}}\t{{.Architecture}}"
)

var (
	ownFiles = []string{composeFile, metaFile, runFile, envFile, "run.json"}
	volumeID = regexp.MustCompile(`^[0-9a-f]{64}$`)
	carried  = regexp.MustCompile(`^[!-~]{1,512}$`)
)

type cannotMove string

func (r cannotMove) Error() string { return string(r) }

type Image struct {
	Service   string `json:"service"`
	Reference string `json:"-"`
	Digest    string `json:"digest"`
	Platform  string `json:"platform"`
}

type Approved struct {
	Service   string `json:"service"`
	Reference string `json:"reference"`
	Digest    string `json:"digest"`
}

func imagesHash(images []Approved) string {
	sum := sha256.New()
	for _, one := range slices.SortedFunc(slices.Values(images), func(a, b Approved) int { return strings.Compare(a.Service, b.Service) }) {
		fmt.Fprintf(sum, "%s\t%s\t%s\n", one.Service, one.Reference, one.Digest)
	}
	return hex.EncodeToString(sum.Sum(nil))
}

type Survey struct {
	Roots        move.Roots
	Images       []Image
	Bytes, Files int64
	Compose, Env []byte
	Meta         Meta
	Policies     map[string]string
	Tops         map[string]move.Item
}

type surveyor struct {
	e        Env
	name     string
	home     string
	text     []byte
	binds    map[string]bool
	volumes  map[string]string
	services map[string]any
}

func (e Env) survey(ctx context.Context, name string) (Survey, error) {
	var found Survey
	if err := e.managed(name); err != nil {
		return found, err
	}
	dir := e.folder(name)
	meta, err := ReadMeta(dir)
	if err != nil {
		return found, err
	}
	text, _, err := Read(dir)
	if err != nil {
		return found, err
	}
	env, err := readEnv(dir)
	if err != nil {
		return found, err
	}
	found.Compose, found.Env, found.Meta = []byte(text), env, meta
	config, err := load[map[string]any](filepath.Join(dir, runFile))
	if err != nil || config == nil {
		return found, fmt.Errorf("the checked settings of %s on %s cannot be read; start it once first", name, e.server())
	}
	if file := borrowed(found.Compose); file != "" {
		return found, cannotMove(fmt.Sprintf("%s uses %s through include or extends, so it cannot move.", name, file))
	}
	s := surveyor{e: e, name: name, home: home(dir, meta), text: append(slices.Clone(found.Compose), env...), binds: map[string]bool{}, volumes: map[string]string{}, services: asMap(config["services"])}
	if err := s.files(config); err != nil {
		return found, err
	}
	project := asText(config["name"])
	if project == "" {
		project = name
	}
	roots, err := s.named(ctx, asMap(config["volumes"]), project)
	if err != nil {
		return found, err
	}
	for _, rel := range s.outermost() {
		roots["bind:"+filepath.ToSlash(rel)] = filepath.Join(s.home, rel)
	}
	ids, policies, err := s.containers(ctx, roots)
	if err != nil {
		return found, err
	}
	images, err := s.images(ctx, ids)
	if err != nil {
		return found, err
	}
	manifest, err := move.Walk(roots)
	if err != nil {
		return found, err
	}
	found.Tops = map[string]move.Item{}
	for name, items := range manifest {
		found.Tops[name] = items["."]
		for _, item := range items {
			found.Files++
			found.Bytes += item.Size
		}
	}
	found.Roots, found.Images, found.Policies = roots, images, policies
	return found, nil
}

func (s *surveyor) files(config map[string]any) error {
	for _, service := range sortedKeys(s.services) {
		settings := asMap(s.services[service])
		for _, raw := range asList(settings["volumes"]) {
			mount := asMap(raw)
			switch asText(mount["type"]) {
			case "volume":
				key := asText(mount["source"])
				if key == "" {
					return cannotMove(fmt.Sprintf("%s of %s keeps data at %s in a volume with no name; give it a named volume first.", service, s.name, asText(mount["target"])))
				}
				s.volumes[key] = ""
			case "bind":
				if err := s.place(service, asText(mount["source"]), true); err != nil {
					return err
				}
			}
		}
		for _, raw := range asList(settings["env_file"]) {
			if err := s.place(service, filePath(raw), false); err != nil {
				return err
			}
		}
		if path := filePath(settings["env_file"]); path != "" {
			if err := s.place(service, path, false); err != nil {
				return err
			}
		}
		for _, section := range []string{"configs", "secrets"} {
			for _, raw := range asList(settings[section]) {
				source := asText(raw)
				if source == "" {
					source = asText(asMap(raw)["source"])
				}
				if file := asText(asMap(asMap(config[section])[source])["file"]); file != "" {
					if err := s.place(service, file, false); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

func (s *surveyor) place(service, source string, mounted bool) error {
	if source == "" {
		return nil
	}
	path := source
	if !filepath.IsAbs(path) {
		path = filepath.Join(s.home, path)
	}
	path = filepath.Clean(path)
	rel, err := filepath.Rel(s.home, path)
	switch {
	case err == nil && rel == ".":
		return cannotMove(fmt.Sprintf("%s mounts its whole folder into %s, so it cannot move.", s.name, service))
	case err != nil || !filepath.IsLocal(rel) || written(s.text, path) || linked(s.home, rel):
		return cannotMove(fmt.Sprintf("%s uses %s from outside its folder, so it cannot move.", s.name, path))
	case rel == envFile && !mounted:
		return nil
	case slices.Contains(ownFiles, rel):
		return cannotMove(fmt.Sprintf("%s mounts Krynodes' own %s into %s, so it cannot move.", s.name, rel, service))
	}
	s.binds[rel] = true
	return nil
}

func linked(base, rel string) bool {
	if rel == "." {
		return false
	}
	at := base
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		at = filepath.Join(at, part)
		info, err := os.Lstat(at)
		if err != nil {
			return false
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return true
		}
	}
	return false
}

func written(text []byte, path string) bool {
	for rest := text; ; {
		at := bytes.Index(rest, []byte(path))
		if at < 0 {
			return false
		}
		rest = rest[at+len(path):]
		if len(rest) == 0 || strings.ContainsRune(":\"' \t\r\n,]}/\\", rune(rest[0])) {
			return true
		}
	}
}

func (s *surveyor) outermost() []string {
	rels := slices.SortedFunc(maps.Keys(s.binds), func(a, b string) int { return len(a) - len(b) })
	var kept []string
	for _, rel := range rels {
		if !slices.ContainsFunc(kept, func(outer string) bool {
			inner, err := filepath.Rel(outer, rel)
			return err == nil && filepath.IsLocal(inner)
		}) {
			kept = append(kept, rel)
		}
	}
	return kept
}

func (s *surveyor) named(ctx context.Context, declared map[string]any, project string) (move.Roots, error) {
	roots := move.Roots{}
	names, err := s.resolve(declared, project)
	if err != nil || len(names) == 0 {
		return roots, err
	}
	keys := slices.Sorted(maps.Keys(s.volumes))
	output, err := s.e.docker(ctx, stepTimeout, append([]string{"volume", "inspect", "--format", volumeFormat}, names...)...)
	if err != nil {
		return nil, failed("volume inspect", output, err)
	}
	seen := map[string][]string{}
	for line := range strings.SplitSeq(string(output), "\n") {
		if fields := strings.Split(strings.TrimRight(line, "\r"), "\t"); len(fields) == 5 {
			seen[fields[0]] = fields
		}
	}
	for _, key := range keys {
		name := s.volumes[key]
		fields, ok := seen[name]
		if !ok || !filepath.IsAbs(fields[4]) {
			return nil, fmt.Errorf("Docker did not say where %s keeps %s on %s", s.name, name, s.e.server())
		}
		var options map[string]string
		json.Unmarshal([]byte(fields[2]), &options)
		if fields[1] != "local" || len(options) > 0 {
			return nil, cannotMove(fmt.Sprintf("%s keeps %s with a driver Krynodes cannot copy, so it cannot move.", s.name, name))
		}
		if owner := unset(fields[3]); owner != "" && owner != project {
			return nil, cannotMove(fmt.Sprintf("%s uses the external volume %s, so it cannot move.", s.name, name))
		}
		roots["volume:"+key] = fields[4]
	}
	return roots, nil
}

func (s *surveyor) resolve(declared map[string]any, project string) ([]string, error) {
	var names []string
	for _, key := range slices.Sorted(maps.Keys(s.volumes)) {
		volume := asMap(declared[key])
		name := asText(volume["name"])
		if name == "" {
			name = project + "_" + key
		}
		switch driver := asText(volume["driver"]); {
		case volume["external"] == true:
			return nil, cannotMove(fmt.Sprintf("%s uses the external volume %s, so it cannot move.", s.name, name))
		case driver != "" && driver != "local", len(asMap(volume["driver_opts"])) > 0:
			return nil, cannotMove(fmt.Sprintf("%s keeps %s with a driver Krynodes cannot copy, so it cannot move.", s.name, name))
		}
		s.volumes[key] = name
		names = append(names, name)
	}
	return names, nil
}

func unset(text string) string {
	if text == "<no value>" {
		return ""
	}
	return text
}

func (s *surveyor) containers(ctx context.Context, roots move.Roots) (map[string]string, map[string]string, error) {
	ids, policies := map[string]string{}, map[string]string{}
	containers, err := s.e.list(ctx, s.name)
	if err != nil || len(containers) == 0 {
		return ids, policies, err
	}
	output, err := s.e.docker(ctx, stepTimeout, append([]string{"inspect", "--format", containerFormat}, containers...)...)
	if err != nil {
		return nil, nil, failed("inspect", output, err)
	}
	ours := slices.Collect(maps.Values(s.volumes))
	for line := range strings.SplitSeq(string(output), "\n") {
		fields := strings.Split(strings.TrimRight(line, "\r"), "\t")
		if len(fields) != 6 {
			continue
		}
		container, service := strings.TrimPrefix(fields[0], "/"), fields[1]
		policy := fields[3]
		if policy == "" {
			policy = "no"
		}
		if fields[4] != "0" && fields[4] != "" {
			policy += ":" + fields[4]
		}
		policies[container] = policy
		if _, known := ids[service]; !known && service != "" {
			ids[service] = fields[2]
		}
		var mounts []struct{ Type, Name, Source, Destination string }
		if err := json.Unmarshal([]byte(fields[5]), &mounts); err != nil {
			return nil, nil, fmt.Errorf("docker inspect %s answered in a shape Krynodes does not know", container)
		}
		for _, mount := range mounts {
			switch {
			case mount.Type == "bind":
				if !slices.ContainsFunc(slices.Collect(maps.Values(roots)), func(root string) bool {
					rel, err := filepath.Rel(root, mount.Source)
					return err == nil && filepath.IsLocal(rel) && !linked(root, rel)
				}) {
					return nil, nil, cannotMove(fmt.Sprintf("%s uses %s from outside its folder, so it cannot move.", s.name, mount.Source))
				}
			case mount.Type != "volume" || slices.Contains(ours, mount.Name):
			case volumeID.MatchString(mount.Name):
				return nil, nil, cannotMove(fmt.Sprintf("%s of %s keeps data at %s in a volume with no name; give it a named volume first.", service, s.name, mount.Destination))
			default:
				return nil, nil, cannotMove(fmt.Sprintf("%s uses the external volume %s, so it cannot move.", s.name, mount.Name))
			}
		}
	}
	return ids, policies, nil
}

var (
	includeKey = regexp.MustCompile(`^include\s*:\s*(.*)$`)
	extendsKey = regexp.MustCompile(`^(\s*)(?:-\s+)?extends\s*:\s*(.*)$`)
	fileKey    = regexp.MustCompile(`(?:^|[{,\s])file\s*:\s*([^,}\s#]+)`)
	listItem   = regexp.MustCompile(`^\s*-\s*(?:path\s*:\s*)?(?:\[\s*)?([^\s,\]#:]+)`)
	flowItem   = regexp.MustCompile(`^\[\s*([^\s,\]#]+)`)
)

func borrowed(text []byte) string {
	lines := strings.Split(strings.ReplaceAll(string(text), "\r\n", "\n"), "\n")
	for index, line := range lines {
		if found := includeKey.FindStringSubmatch(line); found != nil {
			if item := flowItem.FindStringSubmatch(strings.TrimSpace(found[1])); item != nil {
				return unquote(item[1], "include")
			}
			for _, next := range lines[index+1:] {
				if strings.TrimSpace(next) == "" || strings.HasPrefix(strings.TrimSpace(next), "#") {
					continue
				}
				item := listItem.FindStringSubmatch(next)
				if item != nil && item[1] == "path" {
					continue
				}
				if item != nil && strings.HasPrefix(next, " ") {
					return unquote(item[1], "include")
				}
				break
			}
			return "include"
		}
		found := extendsKey.FindStringSubmatch(line)
		if found == nil {
			continue
		}
		if file := fileKey.FindStringSubmatch(found[2]); file != nil {
			return unquote(file[1], "extends")
		}
		if value := strings.TrimSpace(found[2]); value != "" && !strings.HasPrefix(value, "#") {
			continue
		}
		indent := len(found[1])
		for _, next := range lines[index+1:] {
			trimmed := strings.TrimSpace(next)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			if len(next)-len(strings.TrimLeft(next, " \t")) <= indent {
				break
			}
			if file := fileKey.FindStringSubmatch(next); file != nil {
				return unquote(file[1], "extends")
			}
		}
	}
	return ""
}

func unquote(value, key string) string {
	value = strings.Trim(value, `"'`)
	if value == "" {
		return key
	}
	return value
}

func (s *surveyor) images(ctx context.Context, ids map[string]string) ([]Image, error) {
	var images []Image
	if len(s.services) > maxImages {
		return nil, cannotMove(fmt.Sprintf("%s runs more than %d images, so it cannot move.", s.name, maxImages))
	}
	for _, service := range sortedKeys(s.services) {
		reference := asText(asMap(s.services[service])["image"])
		if reference != "" && !carried.MatchString(reference) {
			return nil, cannotMove(fmt.Sprintf("%s of %s uses an image name Krynodes cannot carry, so it cannot move.", service, s.name))
		}
		image := ids[service]
		if image == "" {
			image = reference
		}
		none := cannotMove(fmt.Sprintf("%s of %s runs an image with no registry digest, so it cannot move.", service, s.name))
		if image == "" || reference == "" {
			return nil, none
		}
		output, err := s.e.docker(ctx, stepTimeout, "image", "inspect", "--format", pictureFormat, image)
		fields := strings.Split(strings.TrimSpace(string(output)), "\t")
		var digests []string
		if err != nil || len(fields) != 3 || json.Unmarshal([]byte(fields[0]), &digests) != nil {
			return nil, none
		}
		index := slices.IndexFunc(digests, func(digest string) bool {
			repo, _, found := strings.Cut(digest, "@")
			return found && repository(repo) == repository(reference)
		})
		if index < 0 {
			return nil, none
		}
		images = append(images, Image{Service: service, Reference: reference, Digest: digests[index], Platform: fields[1] + "/" + fields[2]})
	}
	return images, nil
}

func repository(reference string) string {
	name, _, _ := strings.Cut(reference, "@")
	if colon := strings.LastIndex(name, ":"); colon > strings.LastIndex(name, "/") {
		name = name[:colon]
	}
	host, rest, found := strings.Cut(name, "/")
	if !found || !strings.ContainsAny(host, ".:") && host != "localhost" {
		host, rest = "docker.io", name
	}
	if host == "index.docker.io" {
		host = "docker.io"
	}
	if host == "docker.io" && !strings.Contains(rest, "/") {
		rest = "library/" + rest
	}
	return host + "/" + rest
}

func (e Env) measure(ctx context.Context, cmd trust.Command, _ func(string)) (string, error) {
	name := cmd.Name
	found, err := e.survey(ctx, name)
	var refusal *string
	var no cannotMove
	switch {
	case errors.As(err, &no):
		text := clip(no.Error(), maxRefusal)
		refusal = &text
	case err != nil:
		return "", err
	}
	sum := sha256.Sum256(found.Compose)
	shown := []Approved{}
	for _, one := range found.Images {
		shown = append(shown, Approved{Service: one.Service, Reference: one.Reference, Digest: one.Digest})
	}
	encoded, err := json.Marshal(struct {
		Bytes   int64      `json:"bytes"`
		Files   int64      `json:"files"`
		Compose string     `json:"compose"`
		Text    string     `json:"text"`
		Access  string     `json:"access"`
		Network []int      `json:"network"`
		Images  []Approved `json:"images"`
		Refusal *string    `json:"refusal"`
	}{found.Bytes, found.Files, hex.EncodeToString(sum[:]), string(found.Compose), found.Meta.Access, found.Meta.Network, shown, refusal})
	if err != nil {
		return "", err
	}
	if len(encoded) > maxOutput {
		return "", fmt.Errorf("the compose file of %s does not fit in one answer", name)
	}
	if err := e.deliver(ctx, cmd.Args["to"], string(encoded)); err != nil {
		return "", err
	}
	return fmt.Sprintf("The size of %s.", name), nil
}
