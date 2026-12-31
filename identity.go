package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/golang-jwt/jwt/v5"
)

var errInvalid = errors.New("invalid identity")
var errKeys = errors.New("issuer keys unavailable")

func endpoint(raw string) bool {
	u, e := url.Parse(raw)
	return e == nil && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && (u.Scheme == "https" || u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "::1" || u.Hostname() == "localhost"))
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
func clientHTTP() *http.Client {
	return &http.Client{Timeout: 10 * time.Second, CheckRedirect: noRedirect}
}

type keyTransport struct {
	base http.RoundTripper
	file string
}

func (t keyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.file != "" {
		data, err := os.ReadFile(t.file)
		if err != nil {
			return nil, err
		}
		req = req.Clone(req.Context())
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(data)))
	}
	return t.base.RoundTrip(req)
}

type verifier struct {
	id   string
	kind string
	v    *oidc.IDTokenVerifier
}

func newVerifier(name string, i Identity) (verifier, error) {
	if !endpoint(i.Issuer) || !endpoint(i.JWKS) {
		return verifier{}, errors.New("invalid issuer or JWKS URL")
	}
	hc := clientHTTP()
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if i.CA != "" {
		pem, err := os.ReadFile(i.CA)
		if err != nil {
			return verifier{}, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return verifier{}, errors.New("invalid issuer CA")
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	hc.Transport = keyTransport{tr, i.Token}
	keys := oidc.NewRemoteKeySet(oidc.ClientContext(context.Background(), hc), i.JWKS)
	return verifier{name, i.Kind, oidc.NewVerifier(i.Issuer, keys, &oidc.Config{ClientID: i.Audience, SupportedSigningAlgs: []string{oidc.RS256}})}, nil
}

type claims struct {
	Repository string          `json:"repository"`
	Owner      string          `json:"repository_owner"`
	RepoID     string          `json:"repository_id"`
	OwnerID    string          `json:"repository_owner_id"`
	Event      string          `json:"event_name"`
	Ref        string          `json:"ref"`
	Protected  json.RawMessage `json:"ref_protected"`
	Job        string          `json:"job_workflow_ref"`
	Run        string          `json:"run_id"`
	Kube       struct {
		Namespace      string
		ServiceAccount struct{ Name string }
	} `json:"kubernetes.io"`
}

func workflow(job string) Workflow {
	name, ref, ok := strings.Cut(job, "@")
	parts := strings.SplitN(name, "/", 3)
	if !ok || len(parts) != 3 || ref == "" {
		return Workflow{}
	}
	return Workflow{parts[0], parts[1], parts[2], ref}
}

func identity(ctx context.Context, vs map[string]verifier, raw string) (Subject, error) {
	// Only use the unverified issuer as an index into the fixed verifier set.
	hint := &jwt.RegisteredClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(raw, hint); err != nil {
		return Subject{}, errInvalid
	}
	v, ok := vs[hint.Issuer]
	if !ok {
		return Subject{}, errInvalid
	}
	tok, err := v.v.Verify(ctx, raw)
	if err != nil {
		if strings.Contains(err.Error(), "fetching keys") {
			return Subject{}, errKeys
		}
		return Subject{}, errInvalid
	}
	var c claims
	if tok.Issuer != hint.Issuer || tok.Subject == "" || tok.IssuedAt.IsZero() || tok.IssuedAt.After(time.Now().Add(time.Minute)) || !tok.Expiry.After(tok.IssuedAt) || tok.Claims(&c) != nil {
		return Subject{}, errInvalid
	}
	s := Subject{Issuer: v.id}
	if v.kind == "kubernetes" {
		s.Namespace = c.Kube.Namespace
		s.ServiceAccount = c.Kube.ServiceAccount.Name
		if s.Namespace == "" || s.ServiceAccount == "" || tok.Subject != fmt.Sprintf("system:serviceaccount:%s:%s", s.Namespace, s.ServiceAccount) {
			return Subject{}, errInvalid
		}
		return s, nil
	}
	owner, repo, _ := strings.Cut(c.Repository, "/")
	if !validName(owner) || !validName(repo) || owner != c.Owner || c.OwnerID != "" && !number.MatchString(c.OwnerID) || c.RepoID != "" && !number.MatchString(c.RepoID) {
		return Subject{}, errInvalid
	}
	s.Condition = Condition{Repository: c.Repository, Owner: c.Owner, OwnerID: c.OwnerID, RepoID: c.RepoID, Event: c.Event, Ref: c.Ref, Workflow: workflow(c.Job)}
	s.Run = c.Run
	switch string(c.Protected) {
	case "true", `"true"`:
		s.Protected = new(true)
	case "false", `"false"`:
		s.Protected = new(false)
	case "", "null":
	default:
		return Subject{}, errInvalid
	}
	return s, nil
}
