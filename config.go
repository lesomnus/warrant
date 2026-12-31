package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Server   struct{ Addr string }
	Issuers  map[string]Identity
	Backends map[string]Backend
	Policy   []Rule
	// Legacy deployments had one GitHub App and at most two issuers.
	Org, Issuer, Audience string
	JWKS                  string `yaml:"jwks_url"`
	GitHub                *Backend
	Kubernetes            *Identity
	legacy                bool
}

type Identity struct {
	Kind, Issuer, Audience string
	JWKS                   string `yaml:"jwks_url"`
	CA                     string `yaml:"ca_file"`
	Token                  string `yaml:"token_file"`
}

type Backend struct {
	Kind, Org        string
	AppID            int64  `yaml:"app_id"`
	PrivateKey       string `yaml:"private_key"`
	API              string `yaml:"api_base"`
	Endpoint, Region string
	S3Endpoint       string `yaml:"s3_endpoint"`
	Role             string `yaml:"role_arn"`
	Key              string `yaml:"access_key_id"`
	Secret           string `yaml:"secret_access_key"`
}

type Rule struct {
	Name, Issuer, Kind, Org string
	Match                   Condition
	Grant                   Grant
}

type Grant struct {
	Backend, Repository, Bucket, Prefix string
	Repositories                        []string
	Duration                            time.Duration
	Permissions                         []Permission
}

type Permission struct {
	Allow map[string]string
	When  Condition
}

var envRef = regexp.MustCompile(`\$\{env:([A-Za-z_][A-Za-z0-9_]*)(:-([^}]*))?\}`)

// Expand scalar values after parsing so that a multiline secret stays one string.
// Re-encode to retain KnownFields checks after normalizing legacy permissions.
func normalize(n *yaml.Node, path string, legacy bool) error {
	switch n.Kind {
	case yaml.AliasNode:
		return errors.New("YAML aliases are not supported")
	case yaml.MappingNode:
		for i := 0; i < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if k.Value == "<<" {
				return errors.New("YAML merges are not supported")
			}
			p := path + "/" + k.Value
			if legacy && p == "/policy/grant/permissions" && v.Kind == yaml.MappingNode {
				allow := &yaml.Node{Kind: yaml.ScalarNode, Value: "allow", Tag: "!!str"}
				block := &yaml.Node{Kind: yaml.MappingNode, Content: []*yaml.Node{allow, v}}
				n.Content[i+1] = &yaml.Node{Kind: yaml.SequenceNode, Content: []*yaml.Node{block}}
			}
			if err := normalize(v, p, legacy); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		for _, child := range n.Content {
			if err := normalize(child, path, legacy); err != nil {
				return err
			}
		}
	case yaml.ScalarNode:
		if n.Tag == "!!null" {
			return fmt.Errorf("null field at %s", path)
		}
		if n.Value == "" && (strings.Contains(path, "/when/") || strings.HasPrefix(path, "/policy/match/")) {
			return fmt.Errorf("empty condition at %s", path)
		}
		if envRef.MatchString(n.Value) {
			n.Tag = "!!str"
			n.Value = envRef.ReplaceAllStringFunc(n.Value, func(ref string) string {
				m := envRef.FindStringSubmatch(ref)
				if v := os.Getenv(m[1]); v != "" {
					return v
				}
				return m[3]
			})
			if strings.HasSuffix(path, "/app_id") {
				n.Tag = "!!int"
				if n.Value == "" {
					n.Value = "0"
				}
			}
			if n.Value == "" && !strings.HasSuffix(path, "/private_key") && !strings.HasSuffix(path, "/access_key_id") && !strings.HasSuffix(path, "/secret_access_key") {
				return fmt.Errorf("empty environment value at %s", path)
			}
		}
	}
	return nil
}

func decode(data []byte, out any) error {
	d := yaml.NewDecoder(bytes.NewReader(data))
	d.KnownFields(true)
	if err := d.Decode(out); err != nil {
		return err
	}
	if d.Decode(new(yaml.Node)) != io.EOF {
		return errors.New("expected one YAML document")
	}
	return nil
}

func parseConfig(data []byte) (*Config, error) {
	var doc yaml.Node
	if err := decode(data, &doc); err != nil {
		return nil, err
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("expected configuration mapping")
	}
	root := doc.Content[0]
	legacy := true
	for i := 0; i < len(root.Content); i += 2 {
		switch root.Content[i].Value {
		case "issuers", "backends":
			legacy = false
		}
	}
	if err := normalize(root, "", legacy); err != nil {
		return nil, err
	}
	buf, err := yaml.Marshal(root)
	if err != nil {
		return nil, errors.New("invalid YAML")
	}
	c := &Config{legacy: legacy}
	if err = decode(buf, c); err != nil {
		return nil, errors.New("invalid configuration fields or types")
	}
	if c.Server.Addr == "" {
		c.Server.Addr = ":8080"
	}
	if legacy {
		if c.GitHub == nil {
			return nil, errors.New("missing github")
		}
		if c.Org == "" {
			c.Org = c.GitHub.Org
		}
		if c.Org == "" || c.GitHub.Org != "" && c.Org != c.GitHub.Org {
			return nil, errors.New("missing or conflicting org")
		}
		if c.Issuer == "" {
			c.Issuer = "https://token.actions.githubusercontent.com"
		}
		c.Issuers = map[string]Identity{"github": {Kind: "github", Issuer: c.Issuer, Audience: c.Audience, JWKS: c.JWKS}}
		if k := c.Kubernetes; k != nil {
			k.Kind = "kubernetes"
			if k.Audience == "" {
				k.Audience = c.Audience
			}
			const base = "/var/run/secrets/kubernetes.io/serviceaccount/"
			if k.CA == "" {
				k.CA = base + "ca.crt"
			}
			if k.Token == "" {
				k.Token = base + "token"
			}
			c.Issuers["kubernetes"] = *k
		}
		c.GitHub.Kind = "github-app"
		c.Backends = map[string]Backend{"github": *c.GitHub}
	} else if c.GitHub != nil || c.Kubernetes != nil || c.Org != "" || c.Issuer != "" || c.JWKS != "" || c.Audience != "" {
		return nil, errors.New("mixed legacy and named configuration")
	}
	if len(c.Policy) == 0 {
		return nil, errors.New("no policies")
	}
	seen := map[string]bool{}
	for name, id := range c.Issuers {
		if name == "" || id.Issuer == "" || seen[id.Issuer] || id.Audience == "" || id.Kind != "github" && id.Kind != "kubernetes" {
			return nil, fmt.Errorf("invalid or duplicate issuer %q", name)
		}
		seen[id.Issuer] = true
		if id.JWKS == "" {
			suffix := "/.well-known/jwks"
			if id.Kind == "kubernetes" {
				suffix = "/openid/v1/jwks"
			}
			id.JWKS = strings.TrimSuffix(id.Issuer, "/") + suffix
		}
		c.Issuers[name] = id
	}
	for name, b := range c.Backends {
		if name == "" || b.Kind != "github-app" && b.Kind != "s3-sts" {
			return nil, fmt.Errorf("invalid backend %q", name)
		}
		if b.Kind == "s3-sts" && (b.Org != "" || b.PrivateKey != "" || b.AppID != 0 || b.API != "") || b.Kind == "github-app" && (b.Role != "" || b.Region != "" || b.Key != "" || b.Secret != "" || b.Endpoint != "" || b.S3Endpoint != "") {
			return nil, fmt.Errorf("mixed backend settings for %s", name)
		}
	}
	names := map[string]bool{}
	for i := range c.Policy {
		r := &c.Policy[i]
		if names[r.Name] || r.Name == "" {
			return nil, fmt.Errorf("empty or duplicate policy name %q", r.Name)
		}
		names[r.Name] = true
		if err := c.compile(r); err != nil {
			return nil, fmt.Errorf("policy %s: %w", r.Name, err)
		}
	}
	return c, nil
}
