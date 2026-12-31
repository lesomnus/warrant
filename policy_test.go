package main

import (
	"os"
	"strings"
	"testing"
)

func sample(t *testing.T) string {
	t.Helper()
	b, e := os.ReadFile("examples/warrant.yaml")
	if e != nil {
		t.Fatal(e)
	}
	return string(b)
}

func configFor(t *testing.T, data string) *Config {
	t.Helper()
	c, e := parseConfig([]byte(data))
	if e != nil {
		t.Fatal(e)
	}
	return c
}

func TestExamples(t *testing.T) {
	c := configFor(t, sample(t))
	b, e := os.ReadFile("examples/cases.yaml")
	if e != nil {
		t.Fatal(e)
	}
	if e = c.check(b, false); e != nil {
		t.Fatal(e)
	}
}

func TestPolicy(t *testing.T) {
	c := configFor(t, sample(t))
	s := Subject{Issuer: "actions", Condition: Condition{Owner: "example", OwnerID: "123456", Repository: "example/app", RepoID: "42", Event: "push", Ref: "refs/heads/team/dev", Protected: new(true)}}
	expect := func(s Subject, grant, want string) {
		t.Helper()
		d, e := c.decide(grant, s)
		if want == "denied" && e == denied {
			return
		}
		if e != nil || d.summary() != want {
			t.Fatalf("%s: %s / %v", grant, d.summary(), e)
		}
	}
	expect(s, "buildkit", "bucket:list,objects:write")
	expect(s, "deploy", "contents:read")
	expect(s, "", "denied")
	expect(s, "modules", "denied")
	expect(s, "missing", "denied")
	ps := c.Policy[0].Grant.Permissions
	ps[0], ps[1] = ps[1], ps[0]
	expect(s, "buildkit", "bucket:list,objects:write")
	for _, event := range []string{"pull_request", "pull_request_target", "workflow_dispatch", ""} {
		tmp := s
		tmp.Event = event
		expect(tmp, "buildkit", "bucket:list,objects:read")
	}
	tmp := s
	tmp.Ref = "refs/tags/v1"
	expect(tmp, "buildkit", "bucket:list,objects:read")
	tmp = s
	tmp.Protected = nil
	expect(tmp, "buildkit", "bucket:list,objects:read")
	tmp.Protected = new(false)
	expect(tmp, "buildkit", "bucket:list,objects:read")
	tmp = s
	tmp.OwnerID = "999"
	expect(tmp, "buildkit", "denied")
	tmp = s
	tmp.RepoID = ""
	expect(tmp, "buildkit", "denied")
	tmp.RepoID = "../other"
	expect(tmp, "buildkit", "denied")
	c.Policy[0].Grant.Permissions = ps[:1]
	tmp = s
	tmp.Event = "pull_request"
	expect(tmp, "buildkit", "denied")
}

func TestConfigurationErrors(t *testing.T) {
	src := sample(t)
	for _, pair := range [][2]string{
		{"objects: read", "objects: delete"}, {"objects: read", "contents: read"}, {"ref_protected: true", "ref_proteced: true"},
		{"repos/{{ repository_id }}/", "repos/*/"}, {"repository_id }}", "unknown }}"}, {"repository_id }}", "repository_id }}/.."},
		{"backend: storage", "backend: unknown"}, {"name: deploy", "name: buildkit"}, {"serviceaccount: fetcher", "serviceaccount: ''"},
		{"duration: 1h", "duration: 1m"}, {"issuer: actions", "issuer: cluster"}, {"repository_owner_id: \"123456\"", "repository_owner_id: null"},
		{"  - name: deploy", "  - name: deploy\n    kind: github"}, {"event_name: push", "event_name: push\n            event_name: pull_request"},
	} {
		x := strings.Replace(src, pair[0], pair[1], 1)
		if x == src {
			t.Fatalf("unmatched test %q", pair)
		}
		if _, err := parseConfig([]byte(x)); err == nil {
			t.Errorf("accepted %q", pair)
		}
	}
}

const legacyConfig = `audience: ci
issuer: https://issuer.example.org
github:
  org: example
  app_id: 17
  private_key: ` + "${env:WARRANT_TEST_KEY}" + `
policy:
  - name: publish
    match:
      ref: refs/heads/main
      workflow:
        repository: tools
        path: .github/workflows/build.yml
        ref: refs/heads/main
    grant:
      repositories: ["{{ repository_name }}.deploy", common]
      permissions:
        contents: write
`

func TestLegacy(t *testing.T) {
	t.Setenv("WARRANT_TEST_KEY", "first\nsecond\n")
	c := configFor(t, legacyConfig)
	if c.Backends["github"].PrivateKey != "first\nsecond\n" {
		t.Fatal("multiline env")
	}
	ex := example{Repository: "example/app", Ref: "refs/heads/main", Workflow: "example/tools/.github/workflows/build.yml@refs/heads/main"}
	d, e := c.simulate(ex)
	if e != nil || d.target() != "example/app.deploy,example/common" || d.summary() != "contents:write" {
		t.Fatal(d, e)
	}
	c.Policy[0].Match.Ref = "refs/heads/*"
	if _, err := c.simulate(ex); err != denied {
		t.Fatal("legacy wildcard changed meaning")
	}
	ex.Workflow = "other/tools/.github/workflows/build.yml@refs/heads/main"
	if _, err := c.simulate(ex); err != denied {
		t.Fatal("workflow owner")
	}
}
