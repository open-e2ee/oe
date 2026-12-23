package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/open-e2ee/oe/internal/binding"
)

const (
	testHandle     = "project_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA0"
	otherHandle    = "project_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB0"
	testSandbox    = "envver_SSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSS0"
	testProduction = "envver_PPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPP0"
)

// targetSource is the section that oe writes for a target with an inactive
// Production.
const targetSource = "  target: {\n    version: 1,\n    projectHandle: \"" + testHandle + "\",\n    sandboxVersion: \"" + testSandbox + "\",\n    productionVersion: null,\n  },\n"

func testTarget() *binding.Target {
	return &binding.Target{Version: 1, ProjectHandle: testHandle, SandboxVersion: testSandbox}
}

func TestCreateWritesTheTargetAfterTheSlug(t *testing.T) {
	path := filepath.Join(t.TempDir(), Filename)
	value := New("secure-chat")
	value.Target = testTarget()
	if err := Create(path, value); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(contents), "  project: \"secure-chat\",\n"+targetSource+"  signalRelay: {\n") {
		t.Fatalf("the new file is\n%s\n%v", contents, err)
	}
	if loaded, err := Load(path); err != nil || !reflect.DeepEqual(loaded, value) {
		t.Fatalf("the new file loads as %#v, %v", loaded, err)
	}
}

// A person's comments survive the first binding and each rebind.
func TestEditOfTheTargetKeepsEveryOtherByte(t *testing.T) {
	path := writeConfig(t, ordered)
	bind := func(target *binding.Target, want string) {
		t.Helper()
		if err := Edit(path, Change{Path: []string{"target"}, Value: target}); err != nil {
			t.Fatal(err)
		}
		requireFile(t, path, want)
		if value, err := Load(path); err != nil || !reflect.DeepEqual(value.Target, target) {
			t.Fatalf("the edited file loads target %#v, %v", value.Target, err)
		}
	}
	const last = "  product: \"signal-relay\",\n"
	const added = "  target: {\n    productionVersion: null,\n    projectHandle: \"" + testHandle + "\",\n    sandboxVersion: \"" + testSandbox + "\",\n    version: 1,\n  },\n"
	bind(testTarget(), strings.Replace(ordered, last, last+added, 1))

	noted := strings.Replace(targetSource, "productionVersion: null,", "productionVersion: null, // not yet", 1)
	if err := os.WriteFile(path, []byte(strings.Replace(ordered, last, last+noted, 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	production := binding.EnvironmentVersion(testProduction)
	rebound := testTarget()
	rebound.ProjectHandle, rebound.ProductionVersion = otherHandle, &production
	bind(rebound, strings.Replace(ordered, last, last+strings.NewReplacer(testHandle, otherHandle, "null", `"`+testProduction+`"`).Replace(noted), 1))
	bind(testTarget(), strings.Replace(ordered, last, last+noted, 1))
}

func TestLoadRefusesAPartialOrMalformedTarget(t *testing.T) {
	bound := strings.Replace(sample, "  signalRelay: {\n", targetSource+"  signalRelay: {\n", 1)
	if value, err := Load(writeConfig(t, bound)); err != nil || !reflect.DeepEqual(value.Target, testTarget()) {
		t.Fatalf("a bound file loads target %#v, %v", value.Target, err)
	}
	for name, test := range map[string]struct{ from, to, path string }{
		"null target":           {targetSource, "  target: null,\n", "target"},
		"empty target":          {targetSource, "  target: {},\n", "target.projectHandle"},
		"other version":         {"version: 1", "version: 2", "target.version"},
		"no version":            {"    version: 1,\n", "", "target.version"},
		"no handle":             {"    projectHandle: \"" + testHandle + "\",\n", "", "target.projectHandle"},
		"slug as handle":        {testHandle, "secure-chat", "target.projectHandle"},
		"no sandbox version":    {"    sandboxVersion: \"" + testSandbox + "\",\n", "", "target.sandboxVersion"},
		"null sandbox version":  {`"` + testSandbox + `"`, "null", "target.sandboxVersion"},
		"revision as version":   {testSandbox, "7", "target.sandboxVersion"},
		"no production version": {"    productionVersion: null,\n", "", "target.productionVersion"},
		"empty production":      {"productionVersion: null", `productionVersion: ""`, "target.productionVersion"},
		"unknown field":         {"version: 1", `slug: "secure-chat", version: 1`, "target.slug"},
	} {
		t.Run(name, func(t *testing.T) {
			if !strings.Contains(bound, test.from) {
				t.Fatalf("the bound file has no %q", test.from)
			}
			failure := requireCode(t, loadError(writeConfig(t, strings.Replace(bound, test.from, test.to, 1))), "CONFIG_INVALID")
			requireFieldError(t, failure, test.path, "")
		})
	}
	t.Run("v2 file", func(t *testing.T) {
		source := strings.Replace(v2Sample, "  relay: {\n", targetSource+"  relay: {\n", 1)
		requireFieldError(t, requireCode(t, loadError(writeConfig(t, source)), "CONFIG_INVALID"), "target", "not allowed")
	})
}
