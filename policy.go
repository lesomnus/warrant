package main

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

type Workflow struct {
	Owner      string `yaml:"owner" json:"owner,omitzero"`
	Repository string `yaml:"repository" json:"repository,omitzero"`
	Path       string `yaml:"path" json:"path,omitzero"`
	Ref        string `yaml:"ref" json:"ref,omitzero"`
}

type Condition struct {
	Repository     string   `yaml:"repository" json:"repository,omitzero"`
	Owner          string   `yaml:"repository_owner" json:"repository_owner,omitzero"`
	OwnerID        string   `yaml:"repository_owner_id" json:"repository_owner_id,omitzero"`
	RepoID         string   `yaml:"repository_id" json:"repository_id,omitzero"`
	Event          string   `yaml:"event_name" json:"event_name,omitzero"`
	Ref            string   `yaml:"ref" json:"ref,omitzero"`
	Namespace      string   `yaml:"namespace" json:"namespace,omitzero"`
	ServiceAccount string   `yaml:"serviceaccount" json:"serviceaccount,omitzero"`
	Protected      *bool    `yaml:"ref_protected" json:"ref_protected,omitzero"`
	Workflow       Workflow `yaml:"workflow" json:"workflow,omitzero"`
}

type Subject struct {
	Issuer string
	Condition
	Run string
}

type Decision struct {
	Name, Backend, Kind string
	Owner               string
	Repos               []string
	Bucket, Prefix      string
	Duration            time.Duration
	Permissions         map[string]string
}

func (d Decision) target() string {
	if d.Kind == "s3-sts" {
		return d.Bucket + "/" + d.Prefix
	}
	return strings.Join(d.Repos, ",")
}

func (d Decision) summary() string {
	var a []string
	for k, v := range d.Permissions {
		a = append(a, k+":"+v)
	}
	slices.Sort(a)
	return strings.Join(a, ",")
}

var (
	denied   = errors.New("no grant for caller")
	number   = regexp.MustCompile(`^[1-9][0-9]*$`)
	slug     = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
	bucket   = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	variable = regexp.MustCompile(`\{\{ *([a-z_]+) *\}\}`)
)

func validName(s string) bool { return slug.MatchString(s) && s != "." && s != ".." }
func (m Condition) validate(kind string, legacy bool) error {
	if kind == "kubernetes" {
		if m != (Condition{Namespace: m.Namespace, ServiceAccount: m.ServiceAccount}) {
			return errors.New("GitHub condition on Kubernetes identity")
		}
		return nil
	}
	if m.Namespace != "" || m.ServiceAccount != "" {
		return errors.New("Kubernetes condition on GitHub identity")
	}
	if m.OwnerID != "" && !number.MatchString(m.OwnerID) || m.RepoID != "" && !number.MatchString(m.RepoID) {
		return errors.New("invalid numeric ID")
	}
	if m.Workflow != (Workflow{}) && m.Workflow.Repository == "" {
		return errors.New("workflow requires a repository")
	}
	if !legacy && strings.Contains(m.Ref, "*") && (!strings.HasSuffix(m.Ref, "/*") || strings.Count(m.Ref, "*") != 1) {
		return errors.New("only a trailing /* is supported for ref")
	}
	return nil
}

func (m Condition) matches(s Subject, legacy bool) bool {
	for _, p := range [][2]string{
		{m.Owner, s.Owner},
		{m.Repository, s.Repository},
		{m.OwnerID, s.OwnerID},
		{m.RepoID, s.RepoID},
		{m.Event, s.Event},
		{m.Namespace, s.Namespace},
		{m.ServiceAccount, s.ServiceAccount},
		{m.Workflow.Owner, s.Workflow.Owner},
		{m.Workflow.Repository, s.Workflow.Repository},
		{m.Workflow.Ref, s.Workflow.Ref},
		{m.Workflow.Path, s.Workflow.Path},
	} {
		if p[0] != "" && p[0] != p[1] {
			return false
		}
	}
	if m.Protected != nil && (s.Protected == nil || *m.Protected != *s.Protected) {
		return false
	}
	if !legacy && strings.HasSuffix(m.Ref, "/*") {
		prefix := strings.TrimSuffix(m.Ref, "*")
		return strings.HasPrefix(s.Ref, prefix) && len(s.Ref) > len(prefix)
	}
	return m.Ref == "" || m.Ref == s.Ref
}

func render(pattern string, s Subject) (string, error) {
	_, repo, _ := strings.Cut(s.Repository, "/")
	fields := map[string]string{"repository": s.Repository, "repository_name": repo, "repository_owner": s.Owner, "repository_id": s.RepoID, "repository_owner_id": s.OwnerID}
	missing := false
	v := variable.ReplaceAllStringFunc(pattern, func(k string) string {
		x := fields[variable.FindStringSubmatch(k)[1]]
		if x == "" {
			missing = true
		}
		return x
	})
	if missing || strings.ContainsAny(v, "{}") {
		return "", errors.New("unknown or missing template variable")
	}
	return v, nil
}

func targets(g Grant, s Subject, d *Decision) error {
	if d.Kind == "s3-sts" {
		p, err := render(g.Prefix, s)
		if err != nil || !strings.HasSuffix(p, "/") {
			return errors.New("expected a nonempty prefix ending in /")
		}
		for _, seg := range strings.Split(strings.TrimSuffix(p, "/"), "/") {
			if !validName(seg) {
				return errors.New("invalid prefix segment")
			}
		}
		d.Prefix = p
		return nil
	}
	for _, pattern := range g.Repositories {
		repo, err := render(pattern, s)
		if err != nil || !validName(repo) {
			return errors.New("invalid repository template")
		}
		name := d.Owner + "/" + repo
		if slices.Contains(d.Repos, name) {
			return errors.New("duplicate repository")
		}
		d.Repos = append(d.Repos, name)
	}
	return nil
}

func validPermission(kind, key, value string) bool {
	if kind == "s3-sts" {
		return key == "objects" && (value == "read" || value == "write") || key == "bucket" && value == "list"
	}
	switch key {
	case "metadata":
		return value == "read"
	case "contents", "pull_requests", "issues", "actions", "checks", "deployments", "packages", "statuses", "discussions", "workflows", "administration", "environments", "security_events", "pages", "secrets", "variables", "dependabot_secrets", "repository_hooks", "codespaces", "merge_queues", "attestations":
		return value == "read" || value == "write"
	}
	return false
}

func (c *Config) compile(r *Rule) error {
	g := &r.Grant
	if c.legacy {
		if r.Issuer != "" || g.Backend != "" {
			return errors.New("unexpected named reference")
		}
		r.Issuer = r.Kind
		if r.Issuer == "" {
			r.Issuer = "github"
		}
		g.Backend = "github"
		if r.Org == "" {
			r.Org = c.Org
		}
		if r.Issuer == "github" && r.Match.Owner == "" {
			r.Match.Owner = r.Org
		}
	} else if r.Kind != "" || r.Org != "" {
		return errors.New("use named issuer and backend")
	}
	id, ok := c.Issuers[r.Issuer]
	if !ok {
		return errors.New("unknown issuer")
	}
	b, ok := c.Backends[g.Backend]
	if !ok {
		return errors.New("unknown backend")
	}
	if id.Kind == "github" {
		if r.Match.Owner == "" && r.Match.OwnerID == "" {
			return errors.New("GitHub rules need repository_owner or repository_owner_id")
		}
		for j := range g.Permissions {
			wf := &g.Permissions[j].When.Workflow
			if wf.Repository != "" && wf.Owner == "" {
				wf.Owner = r.Match.Owner
				if wf.Owner == "" {
					return errors.New("conditional workflow needs owner")
				}
			}
		}
		if r.Match.Workflow.Repository != "" && r.Match.Workflow.Owner == "" {
			r.Match.Workflow.Owner = r.Match.Owner
			if c.legacy {
				r.Match.Workflow.Owner = r.Org
			}
			if r.Match.Workflow.Owner == "" {
				return errors.New("workflow needs owner")
			}
		}
	} else if r.Match.Namespace == "" || r.Match.ServiceAccount == "" {
		return errors.New("pin namespace and serviceaccount")
	}
	if err := r.Match.validate(id.Kind, c.legacy); err != nil {
		return err
	}
	if b.Kind == "github-app" {
		if g.Bucket != "" || g.Prefix != "" || g.Duration != 0 {
			return errors.New("S3 fields on GitHub grant")
		}
		if !c.legacy {
			r.Org = b.Org
			if r.Org == "" {
				r.Org = r.Match.Owner
			}
		}
		if !validName(r.Org) {
			return errors.New("set target org on GitHub backend")
		}
		if g.Repository != "" {
			if len(g.Repositories) > 0 {
				return errors.New("choose repository or repositories")
			}
			g.Repositories = []string{g.Repository}
		}
		if len(g.Repositories) == 0 || len(g.Repositories) > 500 {
			return errors.New("expected 1..500 repositories")
		}
	} else {
		if g.Repository != "" || len(g.Repositories) > 0 || !bucket.MatchString(g.Bucket) {
			return errors.New("invalid S3 grant")
		}
		if g.Duration == 0 {
			g.Duration = time.Hour
		}
		if g.Duration < 15*time.Minute || g.Duration > 12*time.Hour || g.Duration%time.Second != 0 {
			return errors.New("invalid STS duration")
		}
	}
	if len(g.Permissions) == 0 {
		return errors.New("missing permissions")
	}
	for _, p := range g.Permissions {
		if len(p.Allow) == 0 {
			return errors.New("empty permission block")
		}
		if err := p.When.validate(id.Kind, c.legacy); err != nil {
			return err
		}
		for k, v := range p.Allow {
			if !validPermission(b.Kind, k, v) {
				return fmt.Errorf("unsupported permission %s:%s", k, v)
			}
		}
	}
	sample := Subject{}
	if id.Kind == "github" {
		sample.Condition = Condition{Repository: "example/project", Owner: "example", RepoID: "123456", OwnerID: "4321"}
	}
	return targets(*g, sample, &Decision{Kind: b.Kind, Owner: r.Org})
}

// Match gates the entire grant. Each satisfied permission block contributes
// independently. Write subsumes read, irrespective of declaration order.
func (c *Config) decide(name string, s Subject) (Decision, error) {
	if name == "" && len(c.Policy) == 1 {
		name = c.Policy[0].Name
	}
	for _, r := range c.Policy {
		if r.Name != name || r.Issuer != s.Issuer || !r.Match.matches(s, c.legacy) {
			continue
		}
		g := r.Grant
		d := Decision{
			Name: name, Kind: c.Backends[g.Backend].Kind, Backend: g.Backend,
			Owner: r.Org, Bucket: g.Bucket, Duration: g.Duration,
			Permissions: map[string]string{},
		}
		for _, p := range g.Permissions {
			if !p.When.matches(s, c.legacy) {
				continue
			}
			for k, v := range p.Allow {
				if d.Permissions[k] != "write" {
					d.Permissions[k] = v
				}
			}
		}
		if len(d.Permissions) == 0 || targets(g, s, &d) != nil {
			return Decision{}, denied
		}
		return d, nil
	}
	return Decision{}, denied
}
