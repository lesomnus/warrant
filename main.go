// Command warrant exchanges workload identities for short-lived credentials.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	flags := flag.NewFlagSet("warrant", flag.ContinueOnError)
	file := flags.String("config", "warrant.yaml", "configuration file")
	if err := flags.Parse(args); err != nil {
		return err
	}
	args = flags.Args()
	if len(args) == 0 {
		return errors.New("usage: warrant [--config FILE] serve | policy explain | policy test | policy check")
	}
	data, e := os.ReadFile(*file)
	if e != nil {
		return e
	}
	c, e := parseConfig(data)
	if e != nil {
		return e
	}
	if args[0] == "serve" && len(args) == 1 {
		h, e := newServer(c)
		if e != nil {
			return e
		}
		srv := http.Server{Handler: h, Addr: c.Server.Addr, ReadTimeout: 10 * time.Second, WriteTimeout: 35 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 128 << 10}
		return srv.ListenAndServe()
	}
	if args[0] != "policy" || len(args) < 2 {
		return errors.New("expected serve or policy subcommand")
	}
	switch args[1] {
	case "explain":
		for _, r := range c.Policy {
			g := r.Grant
			fmt.Printf("%s (%s -> %s) match %s\n", r.Name, r.Issuer, g.Backend, describe(r.Match))
			if g.Bucket != "" {
				fmt.Printf("  %s/%s (%s)\n", g.Bucket, g.Prefix, g.Duration)
			} else {
				fmt.Printf("  %s: %s\n", r.Org, strings.Join(g.Repositories, ", "))
			}
			for _, p := range r.Grant.Permissions {
				fmt.Printf("  %v when %s\n", p.Allow, describe(p.When))
			}
		}
		return nil
	case "check":
		f := flag.NewFlagSet("check", flag.ContinueOnError)
		allow := f.Bool("allow-untested", false, "allow policies without a passing positive case")
		if e := f.Parse(args[2:]); e != nil {
			return e
		}
		if f.NArg() > 1 {
			return errors.New("expected a single cases file")
		}
		path := f.Arg(0)
		if path == "" {
			path = "warrant.cases.yaml"
		}
		data, e := os.ReadFile(path)
		if e != nil {
			return e
		}
		return c.check(data, *allow)
	case "test":
		return c.test(args[2:])
	}
	return errors.New("expected policy explain, check or test")
}

func describe(m Condition) string {
	if m == (Condition{}) {
		return "always"
	}
	data, _ := json.Marshal(m)
	return string(data)
}

type example struct {
	Grant, Issuer, Repository, Ref, Workflow, Namespace, ServiceAccount, Expect, Permissions string
	OwnerID                                                                                  string `yaml:"repository_owner_id"`
	RepoID                                                                                   string `yaml:"repository_id"`
	Event                                                                                    string `yaml:"event_name"`
	Protected                                                                                *bool  `yaml:"ref_protected"`
}

func (c *Config) simulate(ex example) (Decision, error) {
	owner, _, _ := strings.Cut(ex.Repository, "/")
	if ex.Issuer == "" {
		kind := "github"
		if ex.Namespace != "" || ex.ServiceAccount != "" {
			kind = "kubernetes"
		}
		for name, i := range c.Issuers {
			if i.Kind == kind {
				if ex.Issuer != "" {
					return Decision{}, errors.New("specify issuer")
				}
				ex.Issuer = name
			}
		}
	}
	i, ok := c.Issuers[ex.Issuer]
	if !ok {
		return Decision{}, errors.New("unknown issuer")
	}
	if i.Kind == "github" {
		if !validName(owner) || !validName(strings.TrimPrefix(ex.Repository, owner+"/")) || !strings.Contains(ex.Repository, "/") || ex.Namespace != "" || ex.ServiceAccount != "" {
			return Decision{}, errors.New("invalid GitHub case")
		}
	} else if ex.Namespace == "" || ex.ServiceAccount == "" || ex.Repository != "" || ex.Ref != "" || ex.Event != "" || ex.Workflow != "" || ex.Protected != nil || ex.RepoID != "" || ex.OwnerID != "" {
		return Decision{}, errors.New("invalid Kubernetes case")
	}
	s := Subject{Issuer: ex.Issuer, Condition: Condition{Owner: owner, Repository: ex.Repository, Ref: ex.Ref, Workflow: workflow(ex.Workflow), Namespace: ex.Namespace, ServiceAccount: ex.ServiceAccount, OwnerID: ex.OwnerID, RepoID: ex.RepoID, Protected: ex.Protected, Event: ex.Event}}
	return c.decide(ex.Grant, s)
}

func (c *Config) check(data []byte, allow bool) error {
	var cases struct{ Cases []example }
	if e := decode(data, &cases); e != nil {
		return e
	}
	if len(cases.Cases) == 0 {
		return errors.New("no policy cases")
	}
	covered := map[string]bool{}
	for n, ex := range cases.Cases {
		d, e := c.simulate(ex)
		if e == denied && ex.Expect == "denied" && ex.Permissions == "" {
			continue
		}
		if e != nil || ex.Expect != d.target() || ex.Permissions != "" && ex.Permissions != d.summary() {
			return fmt.Errorf("case %d (%s): got %q %s (%v), expected %q %s", n+1, ex.Grant, d.target(), d.summary(), e, ex.Expect, ex.Permissions)
		}
		covered[d.Name] = true
	}
	if !allow {
		for _, r := range c.Policy {
			if !covered[r.Name] {
				return fmt.Errorf("untested rule %s", r.Name)
			}
		}
	}
	fmt.Printf("%d cases passed, %d rules covered\n", len(cases.Cases), len(covered))
	return nil
}

func (c *Config) test(args []string) error {
	f := flag.NewFlagSet("test", flag.ContinueOnError)
	var ex example
	fields := map[string]*string{"issuer": &ex.Issuer, "grant": &ex.Grant, "repository": &ex.Repository, "ref": &ex.Ref, "workflow": &ex.Workflow, "namespace": &ex.Namespace, "serviceaccount": &ex.ServiceAccount, "event-name": &ex.Event, "repository-id": &ex.RepoID, "repository-owner-id": &ex.OwnerID}
	for k, v := range fields {
		f.StringVar(v, k, "", k)
	}
	protected := f.String("ref-protected", "", "true or false")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *protected != "" {
		b, e := strconv.ParseBool(*protected)
		if e != nil {
			return e
		}
		ex.Protected = &b
	}
	if f.NArg() > 0 {
		return errors.New("unexpected test arguments")
	}
	d, err := c.simulate(ex)
	if err == denied {
		fmt.Println("denied")
		return nil
	}
	if err != nil {
		return err
	}
	fmt.Println(d.target(), d.summary())
	return nil
}
