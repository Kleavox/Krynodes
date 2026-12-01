package stacks

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Kleavox/krynodes/agent/internal/daemon"
	"github.com/Kleavox/krynodes/agent/internal/move"
	"github.com/Kleavox/krynodes/agent/internal/trust"
)

const (
	anonymousID = "4f3c2b1a0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3c"
	imageID     = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	nginxDigest = "nginx@sha256:2222222222222222222222222222222222222222222222222222222222222222"
)

type stage struct {
	t        *testing.T
	f        *fake
	e        Env
	dir      string
	data     string
	cache    string
	services map[string]any
	volumes  map[string]any
	extra    map[string]any
	mounts   string
}

func staged(t *testing.T) *stage {
	t.Helper()
	f := newFake()
	e := testEnv(t, f)
	s := &stage{t: t, f: f, e: e, dir: managed(t, e, saving("full", "80,443")), mounts: "[]",
		services: map[string]any{"app": map[string]any{"image": "nginx:1.27"}}, volumes: map[string]any{}, extra: map[string]any{}}
	f.on(namesOf, "web-app-1\n")
	f.on("image inspect", `["`+nginxDigest+`"]`+"\tlinux\tamd64\n")
	s.data, s.cache = t.TempDir(), t.TempDir()
	f.on("volume inspect", "web_data\tlocal\tnull\tweb\t"+s.data+"\nweb_cache\tlocal\t{}\tweb\t"+s.cache+"\n")
	return s
}

func (s *stage) write() {
	s.t.Helper()
	config := map[string]any{"name": "web", "services": s.services, "volumes": s.volumes}
	for key, value := range s.extra {
		config[key] = value
	}
	raw, err := json.Marshal(config)
	if err != nil {
		s.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.dir, runFile), raw, 0o600); err != nil {
		s.t.Fatal(err)
	}
	s.f.on("{{json .Mounts}}", "/web-app-1\tapp\t"+imageID+"\tunless-stopped\t0\t"+s.mounts+"\n")
}

func (s *stage) app() map[string]any { return s.services["app"].(map[string]any) }

func (s *stage) mount(kind, source, target string) {
	mount := map[string]any{"type": kind, "target": target}
	if source != "" {
		mount["source"] = source
	}
	s.app()["volumes"] = append(asList(s.app()["volumes"]), any(mount))
}

func (s *stage) survey() (Survey, error) {
	s.t.Helper()
	s.write()
	return s.e.survey(context.Background(), "web")
}

func put(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o640); err != nil {
		t.Fatal(err)
	}
}

func TestASurveyFindsEveryRootOnceAndCountsWhatWalkSees(t *testing.T) {
	s := staged(t)
	data, cache := s.data, s.cache
	put(t, filepath.Join(data, "a.txt"), "aaaaa")
	put(t, filepath.Join(cache, "sub", "b"), "bbb")
	put(t, filepath.Join(s.dir, "files", "f"), "fffffff")
	put(t, filepath.Join(s.dir, "files", "inner.txt"), "iiii")
	put(t, filepath.Join(s.dir, "conf", "app.ini"), "conf=1")
	put(t, filepath.Join(s.dir, "app.env"), "A=1\nB=22\n")
	s.volumes["data"] = map[string]any{"name": "web_data"}
	s.volumes["cache"] = map[string]any{"name": "web_cache"}
	s.volumes["unused"] = map[string]any{"name": "web_unused"}
	s.mount("volume", "data", "/data")
	s.mount("volume", "cache", "/cache")
	s.mount("bind", filepath.Join(s.dir, "files"), "/files")
	s.mount("bind", filepath.Join(s.dir, "conf", "app.ini"), "/etc/app.ini")
	s.mount("tmpfs", "", "/tmp")
	s.app()["env_file"] = []any{map[string]any{"path": filepath.Join(s.dir, "app.env"), "required": true}, map[string]any{"path": filepath.Join(s.dir, ".env"), "required": false}}
	s.services["side"] = map[string]any{"image": "docker.io/library/nginx:1.27-alpine", "volumes": []any{map[string]any{"type": "bind", "source": filepath.Join(s.dir, "files", "inner.txt"), "target": "/inner"}}}
	found, err := s.survey()
	if err != nil {
		t.Fatal(err)
	}
	want := move.Roots{
		"volume:data":       data,
		"volume:cache":      cache,
		"bind:files":        filepath.Join(s.dir, "files"),
		"bind:conf/app.ini": filepath.Join(s.dir, "conf", "app.ini"),
		"bind:app.env":      filepath.Join(s.dir, "app.env"),
	}
	if len(found.Roots) != len(want) {
		t.Fatalf("roots %v", found.Roots)
	}
	for name, path := range want {
		if found.Roots[name] != path {
			t.Fatalf("root %s is %q, want %q (all: %v)", name, found.Roots[name], path, found.Roots)
		}
	}
	if found.Bytes != 34 || found.Files != 10 {
		t.Fatalf("bytes %d files %d", found.Bytes, found.Files)
	}
	images := []Image{{Service: "app", Reference: "nginx:1.27", Digest: nginxDigest, Platform: "linux/amd64"}, {Service: "side", Reference: "docker.io/library/nginx:1.27-alpine", Digest: nginxDigest, Platform: "linux/amd64"}}
	if !slices.Equal(found.Images, images) {
		t.Fatalf("images %+v", found.Images)
	}
	if found.Policies["web-app-1"] != "unless-stopped" || len(found.Policies) != 1 {
		t.Fatalf("policies %v", found.Policies)
	}
	if string(found.Compose) != plainCompose || found.Meta.Access != "full" || !slices.Equal(found.Meta.Network, []int{80, 443}) {
		t.Fatalf("survey %+v", found)
	}
	if s.f.called("volume inspect") != 1 || s.f.called("web_unused") != 0 {
		t.Fatalf("calls %q", s.f.calls)
	}
}

func TestASurveyRefusesDataMoveCannotSee(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "elsewhere")
	for _, item := range []struct {
		name    string
		prepare func(s *stage)
		refusal string
	}{
		{"a bind outside the folder", func(s *stage) {
			s.mount("bind", outside, "/data")
		}, "web uses " + outside + " from outside its folder, so it cannot move."},
		{"an absolute bind in an adopted stack", func(s *stage) {
			home := t.TempDir()
			if err := writeMeta(s.dir, Meta{Access: "full", Network: []int{}, Home: home}); err != nil {
				t.Fatal(err)
			}
			s.mount("bind", filepath.Join(home, "data"), "/data")
			s.mount("bind", outside, "/other")
		}, "web uses " + outside + " from outside its folder, so it cannot move."},
		{"an env_file outside the folder", func(s *stage) {
			s.app()["env_file"] = []any{map[string]any{"path": outside, "required": true}}
		}, "web uses " + outside + " from outside its folder, so it cannot move."},
		{"a config file outside the folder", func(s *stage) {
			s.extra["configs"] = map[string]any{"site": map[string]any{"file": outside}}
			s.app()["configs"] = []any{map[string]any{"source": "site", "target": "/etc/site"}}
		}, "web uses " + outside + " from outside its folder, so it cannot move."},
		{"the whole folder", func(s *stage) {
			s.mount("bind", s.dir, "/app")
		}, "web mounts its whole folder into app, so it cannot move."},
		{"Krynodes' own file", func(s *stage) {
			s.mount("bind", filepath.Join(s.dir, runFile), "/run.json")
		}, "web mounts Krynodes' own compose.run.json into app, so it cannot move."},
		{"Krynodes' own .env as a mount", func(s *stage) {
			s.mount("bind", filepath.Join(s.dir, envFile), "/app/.env")
		}, "web mounts Krynodes' own .env into app, so it cannot move."},
		{"an external volume", func(s *stage) {
			s.volumes["data"] = map[string]any{"name": "shared", "external": true}
			s.mount("volume", "data", "/data")
		}, "web uses the external volume shared, so it cannot move."},
		{"a volume of another project", func(s *stage) {
			s.f.on("volume inspect", "web_data\tlocal\tnull\tother\t"+t.TempDir()+"\n")
			s.volumes["data"] = map[string]any{"name": "web_data"}
			s.mount("volume", "data", "/data")
		}, "web uses the external volume web_data, so it cannot move."},
		{"a volume with another driver", func(s *stage) {
			s.volumes["data"] = map[string]any{"name": "web_data", "driver": "nfs"}
			s.mount("volume", "data", "/data")
		}, "web keeps web_data with a driver Krynodes cannot copy, so it cannot move."},
		{"a volume with driver options", func(s *stage) {
			s.volumes["data"] = map[string]any{"name": "web_data", "driver_opts": map[string]any{"type": "none"}}
			s.mount("volume", "data", "/data")
		}, "web keeps web_data with a driver Krynodes cannot copy, so it cannot move."},
		{"a volume Docker keeps with options", func(s *stage) {
			s.f.on("volume inspect", "web_data\tlocal\t{\"o\":\"bind\"}\tweb\t"+t.TempDir()+"\n")
			s.volumes["data"] = map[string]any{"name": "web_data"}
			s.mount("volume", "data", "/data")
		}, "web keeps web_data with a driver Krynodes cannot copy, so it cannot move."},
		{"an anonymous volume in the compose file", func(s *stage) {
			s.mount("volume", "", "/var/lib/data")
		}, "app of web keeps data at /var/lib/data in a volume with no name; give it a named volume first."},
		{"an anonymous volume from the image", func(s *stage) {
			s.mounts = `[{"Type":"volume","Name":"` + anonymousID + `","Destination":"/var/lib/postgresql/data"}]`
		}, "app of web keeps data at /var/lib/postgresql/data in a volume with no name; give it a named volume first."},
		{"a top-level include", func(s *stage) {
			put(t, filepath.Join(s.dir, composeFile), "include:\n  - ./base.yaml\nservices:\n  app:\n    image: nginx:1.27\n")
		}, "web uses ./base.yaml through include or extends, so it cannot move."},
		{"an extends that names a file", func(s *stage) {
			put(t, filepath.Join(s.dir, composeFile), "services:\n  app:\n    extends:\n      service: base\n      file: common.yaml\n    image: nginx:1.27\n")
		}, "web uses common.yaml through include or extends, so it cannot move."},
		{"a bind built from a variable, seen only by Docker", func(s *stage) {
			s.mounts = `[{"Type":"bind","Source":` + quoted(outside) + `,"Destination":"/data"}]`
		}, "web uses " + outside + " from outside its folder, so it cannot move."},
		{"a container bind the config does not name", func(s *stage) {
			s.mount("bind", filepath.Join(s.dir, "files"), "/files")
			s.mounts = `[{"Type":"bind","Source":` + quoted(filepath.Join(s.dir, "files")) + `,"Destination":"/files"},{"Type":"bind","Source":` + quoted(filepath.Join(s.dir, "other")) + `,"Destination":"/other"}]`
		}, "web uses " + filepath.Join("{dir}", "other") + " from outside its folder, so it cannot move."},
		{"a container volume the config does not name", func(s *stage) {
			s.mounts = `[{"Type":"volume","Name":"web_other","Destination":"/other"},{"Type":"tmpfs","Destination":"/tmp"}]`
		}, "web uses the external volume web_other, so it cannot move."},
		{"an image with no registry digest", func(s *stage) {
			s.f.on("image inspect", "[]\tlinux\tamd64\n")
		}, "app of web runs an image with no registry digest, so it cannot move."},
		{"an image whose digest is from another repository", func(s *stage) {
			s.f.on("image inspect", `["ghcr.io/example/nginx@sha256:2222222222222222222222222222222222222222222222222222222222222222"]`+"\tlinux\tamd64\n")
		}, "app of web runs an image with no registry digest, so it cannot move."},
		{"more than 64 images", func(s *stage) {
			for n := range 64 {
				s.services[fmt.Sprintf("app%d", n)] = map[string]any{"image": "nginx:1.27"}
			}
		}, "web runs more than 64 images, so it cannot move."},
		{"an image name past 512 bytes", func(s *stage) {
			s.app()["image"] = "nginx:" + strings.Repeat("a", 507)
		}, "app of web uses an image name Krynodes cannot carry, so it cannot move."},
		{"an image name with a space", func(s *stage) {
			s.app()["image"] = "nginx: 1.27"
		}, "app of web uses an image name Krynodes cannot carry, so it cannot move."},
		{"an image name that is not ASCII", func(s *stage) {
			s.app()["image"] = "nginx:1.27é"
		}, "app of web uses an image name Krynodes cannot carry, so it cannot move."},
	} {
		t.Run(item.name, func(t *testing.T) {
			s := staged(t)
			item.prepare(s)
			_, err := s.survey()
			var no cannotMove
			want := strings.ReplaceAll(item.refusal, "{dir}", s.dir)
			if !errors.As(err, &no) || err.Error() != want {
				t.Fatalf("got %v, want %q", err, want)
			}
		})
	}
}

func TestSixtyFourImagesOfFullLengthStillMove(t *testing.T) {
	s := staged(t)
	long := "nginx:" + strings.Repeat("a", 506)
	s.app()["image"] = long
	for n := range 63 {
		s.services[fmt.Sprintf("app%d", n)] = map[string]any{"image": "nginx:1.27"}
	}
	found, err := s.survey()
	if err != nil || len(found.Images) != 64 || found.Images[0].Reference != long {
		t.Fatalf("%d images: %v", len(found.Images), err)
	}
}

func quoted(text string) string {
	raw, _ := json.Marshal(text)
	return string(raw)
}

func TestContainerMountsInsideTheRootsPass(t *testing.T) {
	s := staged(t)
	s.volumes["data"] = map[string]any{"name": "web_data"}
	s.mount("volume", "data", "/data")
	s.mount("bind", filepath.Join(s.dir, "files"), "/files")
	s.mounts = `[{"Type":"volume","Name":"web_data","Destination":"/data"},{"Type":"bind","Source":` + quoted(filepath.Join(s.dir, "files")) + `,"Destination":"/files"},` +
		`{"Type":"bind","Source":` + quoted(filepath.Join(s.dir, "files", "inner.txt")) + `,"Destination":"/inner"},{"Type":"tmpfs","Destination":"/tmp"},{"Type":"image","Destination":"/opt"}]`
	if found, err := s.survey(); err != nil || len(found.Roots) != 2 {
		t.Fatalf("%v %v", found.Roots, err)
	}
}

func TestIncludeAndExtendsAreFoundInTheOwnersFile(t *testing.T) {
	for text, want := range map[string]string{
		"include:\n  - ./base.yaml\n":                                    "./base.yaml",
		"include:\n  - path: \"other.yaml\"\n":                           "other.yaml",
		"include:\n  - path:\n      - first.yaml\n      - second.yaml\n": "first.yaml",
		"include: [flow.yaml]\n":                                         "flow.yaml",
		"include:\n":                                                     "include",
		"services:\n  app:\n    extends:\n      file: common.yaml\n      service: b\n": "common.yaml",
		"services:\n  app:\n    extends: { service: b, file: 'c.yaml' }\n":             "c.yaml",
		"services:\n  app:\n    extends: base\n  base:\n    image: nginx\n":            "",
		"services:\n  app:\n    extends:\n      service: base\n    image: x\n":         "",
		"services:\n  app:\n    command: [\"echo\", \"include:\"]\n":                   "",
	} {
		if got := borrowed([]byte(text)); got != want {
			t.Errorf("%q: got %q, want %q", text, got, want)
		}
	}
}

func TestABindWrittenAbsoluteInsideAnAdoptedFolderIsRefused(t *testing.T) {
	s := staged(t)
	home := t.TempDir()
	if err := writeMeta(s.dir, Meta{Access: "full", Network: []int{}, Home: home}); err != nil {
		t.Fatal(err)
	}
	s.mount("bind", filepath.Join(home, "data"), "/data")
	if found, err := s.survey(); err != nil || found.Roots["bind:data"] != filepath.Join(home, "data") {
		t.Fatalf("a relative bind in an adopted folder: %v %v", found.Roots, err)
	}
	put(t, filepath.Join(s.dir, composeFile), "services:\n  app:\n    image: nginx:1.27\n    volumes:\n      - "+filepath.Join(home, "data")+":/data\n")
	_, err := s.survey()
	var no cannotMove
	if !errors.As(err, &no) || err.Error() != "web uses "+filepath.Join(home, "data")+" from outside its folder, so it cannot move." {
		t.Fatalf("got %v", err)
	}
}

func TestTheOwnEnvAsAnEnvFileTravelsInThePlan(t *testing.T) {
	s := staged(t)
	s.app()["env_file"] = []any{map[string]any{"path": filepath.Join(s.dir, envFile), "required": false}}
	found, err := s.survey()
	if err != nil || len(found.Roots) != 0 {
		t.Fatalf("roots %v %v", found.Roots, err)
	}
}

func measured(t *testing.T, e Env, name string) (string, error, map[string]any) {
	t.Helper()
	ctx, output := daemon.WithOutput(context.Background())
	message, err := Handlers(e)["stack/measure"](ctx, command("stack", name, "measure", nil), func(string) {})
	if output() == "" {
		return message, err, nil
	}
	key, _ := testBrowser()
	plain, opening := openFrom(key, e.Sealing.PublicKey(), output())
	if opening != nil {
		t.Fatalf("the answer does not open: %v", opening)
	}
	var answer map[string]any
	if err := json.Unmarshal(plain, &answer); err != nil {
		t.Fatal(err)
	}
	return message, err, answer
}

func TestMeasureSealsItsAnswerAndARefusalIsNotAFailure(t *testing.T) {
	s := staged(t)
	put(t, filepath.Join(s.data, "a.txt"), "aaaaa")
	s.volumes["data"] = map[string]any{"name": "web_data"}
	s.mount("volume", "data", "/data")
	s.write()
	message, err, answer := measured(t, s.e, "web")
	sum := sha256.Sum256([]byte(plainCompose))
	if err != nil || message != "The size of web." {
		t.Fatalf("measure: %q %v", message, err)
	}
	keys := slices.Sorted(func(yield func(string) bool) {
		for key := range answer {
			if !yield(key) {
				return
			}
		}
	})
	if !slices.Equal(keys, []string{"access", "bytes", "compose", "files", "images", "network", "refusal", "text"}) {
		t.Fatalf("answer keys %v", keys)
	}
	if answer["bytes"] != 5.0 || answer["files"] != 2.0 || answer["compose"] != hex.EncodeToString(sum[:]) || answer["text"] != plainCompose ||
		answer["access"] != "full" || answer["refusal"] != nil || len(asList(answer["network"])) != 2 {
		t.Fatalf("answer %v", answer)
	}
	shown, _ := json.Marshal(answer["images"])
	if string(shown) != `[{"digest":"`+nginxDigest+`","reference":"nginx:1.27","service":"app"}]` {
		t.Fatalf("images %s", shown)
	}
	s.mount("volume", "", "/var/lib/data")
	s.write()
	message, err, answer = measured(t, s.e, "web")
	if err != nil || message != "The size of web." || answer["refusal"] != "app of web keeps data at /var/lib/data in a volume with no name; give it a named volume first." || answer["text"] != plainCompose || answer["images"] == nil || len(asList(answer["images"])) != 0 {
		t.Fatalf("a refused measure: %q %v %v", message, err, answer)
	}
	message, err, answer = measured(t, s.e, "ghost")
	if err == nil || err.Error() != "Krynodes does not manage ghost on server-1; adopt it first" || answer != nil {
		t.Fatalf("a failed measure is plain and unsealed: %q %v %v", message, err, answer)
	}
}

func TestMoveVerbsSkipTheSealedFailureAndMeasureAndCancelTheLock(t *testing.T) {
	valid, _ := argsFixture(t)
	e := testEnv(t, newFake())
	for _, one := range valid {
		if one.Kind != "stack" || !slices.Contains([]string{"measure", "move", "receive", "cancel"}, one.Action) {
			continue
		}
		args, ok := one.read()
		if !ok {
			continue
		}
		handle := e.guarded(func(context.Context, trust.Command, func(string)) (string, error) {
			return "", errors.New("web cannot move.")
		})
		ctx, output := daemon.WithOutput(context.Background())
		if _, err := handle(ctx, bare("stack", "web", one.Action, args), func(string) {}); err == nil || err.Error() != "web cannot move." || output() != "" {
			t.Fatalf("%s: %v %q", one.Action, err, output())
		}
	}
	unlock := lock("web")
	defer unlock()
	for _, action := range []string{"measure", "cancel"} {
		done := make(chan error, 1)
		handle := e.guarded(func(context.Context, trust.Command, func(string)) (string, error) { return "Done.", nil })
		go func() {
			_, err := handle(context.Background(), command("stack", "web", action, nil), func(string) {})
			done <- err
		}()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("%s: %v", action, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s waited for the stack's lock", action)
		}
	}
}

func symlinked(t *testing.T, target, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Skipf("symlinks cannot be made here: %v", err)
	}
}

func TestABindThroughASymlinkIsRefused(t *testing.T) {
	outside := t.TempDir()
	put(t, filepath.Join(outside, "sub", "key"), "secret")
	for _, item := range []struct {
		name  string
		build func(t *testing.T, s *stage) string
	}{
		{"a link in the middle", func(t *testing.T, s *stage) string {
			symlinked(t, outside, filepath.Join(s.dir, "link"))
			s.mount("bind", filepath.Join(s.dir, "link", "sub"), "/sub")
			return filepath.Join(s.dir, "link", "sub")
		}},
		{"a link as the last part", func(t *testing.T, s *stage) string {
			symlinked(t, outside, filepath.Join(s.dir, "data"))
			s.mount("bind", filepath.Join(s.dir, "data"), "/data")
			return filepath.Join(s.dir, "data")
		}},
		{"an env_file through a link", func(t *testing.T, s *stage) string {
			symlinked(t, outside, filepath.Join(s.dir, "conf"))
			s.app()["env_file"] = []any{map[string]any{"path": filepath.Join(s.dir, "conf", "sub", "key"), "required": true}}
			return filepath.Join(s.dir, "conf", "sub", "key")
		}},
		{"a container bind through a link inside a root", func(t *testing.T, s *stage) string {
			put(t, filepath.Join(s.dir, "files", "plain"), "x")
			symlinked(t, outside, filepath.Join(s.dir, "files", "link"))
			s.mount("bind", filepath.Join(s.dir, "files"), "/files")
			source := filepath.Join(s.dir, "files", "link", "sub")
			s.mounts = `[{"Type":"bind","Source":` + quoted(filepath.Join(s.dir, "files")) + `,"Destination":"/files"},{"Type":"bind","Source":` + quoted(source) + `,"Destination":"/sub"}]`
			return source
		}},
	} {
		t.Run(item.name, func(t *testing.T) {
			s := staged(t)
			path := item.build(t, s)
			_, err := s.survey()
			var no cannotMove
			if want := "web uses " + path + " from outside its folder, so it cannot move."; !errors.As(err, &no) || err.Error() != want {
				t.Fatalf("got %v, want %q", err, want)
			}
		})
	}
}

func TestTheImagesHashAgreesWithTheSharedFixture(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "packages", "protocol", "src", "fixtures", "move-images.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Images []Approved `json:"images"`
		Hash   string     `json:"hash"`
	}
	if err := json.Unmarshal(raw, &cases); err != nil || len(cases) != 2 {
		t.Fatalf("the fixture: %v", err)
	}
	for _, one := range cases {
		if got := imagesHash(one.Images); got != one.Hash {
			t.Errorf("%d images hash to %s, want %s", len(one.Images), got, one.Hash)
		}
		reversed := slices.Clone(one.Images)
		slices.Reverse(reversed)
		if got := imagesHash(reversed); got != one.Hash {
			t.Errorf("reversed, they hash to %s", got)
		}
	}
}
