package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestExchange(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	appKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var issued atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/keys" {
			enc := func(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
			fmt.Fprintf(w, `{"keys":[{"kty":"RSA","kid":"test","alg":"RS256","n":%q,"e":%q}]}`, enc(key.N.Bytes()), enc(big.NewInt(int64(key.E)).Bytes()))
			return
		}
		_, e := jwt.Parse(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), func(tok *jwt.Token) (any, error) { return &appKey.PublicKey, nil }, jwt.WithIssuer("17"), jwt.WithValidMethods([]string{"RS256"}))
		if e != nil {
			t.Error(e)
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /orgs/example/installation":
			fmt.Fprint(w, `{"id":29}`)
		case "POST /app/installations/29/access_tokens":
			var body struct {
				Repositories []string
				Permissions  map[string]string
			}
			if e := json.NewDecoder(r.Body).Decode(&body); e != nil {
				t.Error(e)
			}
			if !reflect.DeepEqual(body.Repositories, []string{"app.deploy", "common"}) || !reflect.DeepEqual(body.Permissions, map[string]string{"contents": "write"}) {
				t.Errorf("unexpected scope %+v", body)
			}
			issued.Add(1)
			fmt.Fprintf(w, `{"token":"example-token","expires_at":%q}`, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
		}
	}))
	defer api.Close()
	c := configFor(t, legacyConfig)
	b := c.Backends["github"]
	b.API = api.URL
	b.PrivateKey = string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(appKey)}))
	c.Backends["github"] = b
	i := c.Issuers["github"]
	i.JWKS = api.URL + "/keys"
	c.Issuers["github"] = i
	h, e := newServer(c)
	if e != nil {
		t.Fatal(e)
	}
	claims := jwt.MapClaims{"iss": i.Issuer, "aud": "ci", "sub": "repo:example/app:ref:refs/heads/main", "repository": "example/app", "repository_owner": "example", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(), "ref": "refs/heads/main", "job_workflow_ref": "example/tools/.github/workflows/build.yml@refs/heads/main"}
	sign := func(k *rsa.PrivateKey) string {
		j := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		j.Header["kid"] = "test"
		raw, err := j.SignedString(k)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	call := func(path, token string, status int) map[string]any {
		t.Helper()
		var req *http.Request
		if strings.Contains(path, "?") {
			req = httptest.NewRequest("POST", path, nil)
			req.Header.Set("Authorization", "Bearer "+token)
		} else {
			buf, _ := json.Marshal(request{Token: token})
			req = httptest.NewRequest("POST", path, bytes.NewReader(buf))
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		var res map[string]any
		if w.Code != status || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &res) != nil {
			t.Fatalf("status %d, want %d", w.Code, status)
		}
		return res
	}
	old := call("/token?grant=publish", sign(key), 200)
	if len(old) != 4 || old["repository"] != "example/app.deploy,example/common" || old["token"] != "example-token" {
		t.Fatal("legacy response")
	}
	if call("/v1/exchange", sign(key), 200)["kind"] != "github-app" {
		t.Fatal("wrong kind")
	}
	call("/token", sign(appKey), 401)
	for k, v := range map[string]any{"aud": "unrelated", "iss": "https://unknown.example", "exp": time.Now().Add(-time.Minute).Unix(), "ref_protected": "maybe"} {
		old := claims[k]
		claims[k] = v
		call("/token", sign(key), 401)
		claims[k] = old
	}
	claims["ref"] = "refs/heads/dev"
	call("/token", sign(key), 403)
	if issued.Load() != 2 {
		t.Fatal("unexpected credential issuance")
	}
	// Kubernetes service account names are bound to their signed subject.
	i.Kind = "kubernetes"
	v, e := newVerifier("cluster", i)
	if e != nil {
		t.Fatal(e)
	}
	vs := map[string]verifier{i.Issuer: v}
	claims["kubernetes.io"] = map[string]any{"namespace": "demo", "serviceaccount": map[string]string{"name": "builder"}}
	if _, e := identity(t.Context(), vs, sign(key)); e != errInvalid {
		t.Fatal("subject mismatch")
	}
	claims["sub"] = "system:serviceaccount:demo:builder"
	s, e := identity(t.Context(), vs, sign(key))
	if e != nil || s.Namespace != "demo" || s.ServiceAccount != "builder" || s.Repository != "" {
		t.Fatal(s, e)
	}
}

func TestSTS(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
			t.Error("unsigned request")
		}
		if r.FormValue("RoleArn") != "test-role" || r.FormValue("DurationSeconds") != "900" || r.FormValue("Action") != "AssumeRole" {
			t.Error("unexpected role or duration")
		}
		policy := r.FormValue("Policy")
		if !strings.Contains(policy, "arn:aws:s3:::cache/repos/123/*") || !strings.Contains(policy, "s3:AbortMultipartUpload") || strings.Contains(policy, "Delete") || !strings.Contains(policy, `"s3:prefix":"repos/123/*"`) {
			t.Error("wrong scope", policy)
		}
		w.Header().Set("Content-Type", "text/xml")
		fmt.Fprintf(w, `<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>id</AccessKeyId><SecretAccessKey>secret</SecretAccessKey><SessionToken>session</SessionToken><Expiration>%s</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>`, time.Now().Add(15*time.Minute).UTC().Format(time.RFC3339))
	}))
	defer api.Close()
	p, e := provider(Backend{Kind: "s3-sts", Endpoint: api.URL, S3Endpoint: "https://objects.example.org", Region: "us-east-1", Key: "fake", Secret: "fake", Role: "test-role"})
	if e != nil {
		t.Fatal(e)
	}
	d := Decision{Kind: "s3-sts", Duration: 15 * time.Minute, Bucket: "cache", Prefix: "repos/123/", Permissions: map[string]string{"objects": "write", "bucket": "list"}}
	res, e := p.Issue(t.Context(), d)
	if e != nil || res.Access != "read-write" || res.Session != "session" || res.Endpoint != "https://objects.example.org" {
		t.Fatal("bad credential", e)
	}
	d.Permissions = map[string]string{"objects": "read"}
	policy, mode, e := sessionPolicy(d)
	if e != nil || mode != "read" || strings.Contains(policy, "PutObject") || strings.Contains(policy, "ListBucket") {
		t.Fatal("read-only policy")
	}
}

func TestMountedGitHubKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.pem")
	c := configFor(t, strings.Replace(legacyConfig, "${env:WARRANT_TEST_KEY}", path, 1))
	if _, err := newServer(c); err == nil {
		t.Fatal("missing key accepted")
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := newServer(c); err != nil {
		t.Fatal(err)
	}
}
