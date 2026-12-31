package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"
)

type exchange struct {
	config    *Config
	verifiers map[string]verifier
	providers map[string]Provider
}

func newServer(c *Config) (http.Handler, error) {
	x := &exchange{c, map[string]verifier{}, map[string]Provider{}}
	for name, i := range c.Issuers {
		v, e := newVerifier(name, i)
		if e != nil {
			return nil, fmt.Errorf("issuer %s: %w", name, e)
		}
		x.verifiers[i.Issuer] = v
	}
	for name, b := range c.Backends {
		p, e := provider(b)
		if e != nil {
			return nil, fmt.Errorf("backend %s: %w", name, e)
		}
		x.providers[name] = p
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok\n") })
	mux.HandleFunc("POST /token", x.issue)
	mux.HandleFunc("POST /v1/exchange", x.issue)
	return mux, nil
}

type request struct {
	Token string `json:"oidc_token"`
	Grant string `json:"grant"`
}

var malformed = errors.New("invalid request")

func readRequest(w http.ResponseWriter, r *http.Request) (request, error) {
	var q request
	if h := r.Header.Get("Authorization"); h != "" {
		v, ok := strings.CutPrefix(h, "Bearer ")
		if !ok || v == "" || len(v) > 65536 {
			return q, malformed
		}
		return request{v, r.URL.Query().Get("grant")}, nil
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536))
	dec.DisallowUnknownFields()
	if dec.Decode(&q) != nil || q.Token == "" || dec.Decode(new(any)) != io.EOF {
		return request{}, malformed
	}
	return q, nil
}

func (x *exchange) issue(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	var s Subject
	var d Decision
	var result Result
	q, err := readRequest(w, r)
	legacy := r.Pattern == "POST /token"
	if err == nil {
		s, err = identity(ctx, x.verifiers, q.Token)
	}
	if err == nil {
		d, err = x.config.decide(q.Grant, s)
	}
	if err == nil && legacy && d.Kind != "github-app" {
		err = denied
	}
	if err == nil {
		result, err = x.providers[d.Backend].Issue(ctx, d)
	}
	status := http.StatusOK
	if err != nil {
		switch err {
		case malformed:
			status = 400
		case errInvalid:
			status = 401
		case denied:
			status = 403
		case notFound:
			status = 404
		case upstream:
			status = 502
		case errKeys:
			status = 503
		default:
			status = 500
			err = notInstalled
		}
	}
	slog.InfoContext(ctx, "credential exchange",
		"status", status, "issuer", s.Issuer, "repository", s.Repository, "repository_id", s.RepoID,
		"namespace", s.Namespace, "serviceaccount", s.ServiceAccount, "run", s.Run,
		"grant", d.Name, "backend", d.Backend, "target", d.target(),
		"permissions", d.summary(), "expires", result.Expires)
	w.WriteHeader(status)
	if err != nil {
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	if legacy {
		result.Kind = ""
	}
	_ = json.NewEncoder(w).Encode(result)
}
