package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/golang-jwt/jwt/v5"
)

type GitHubResult struct {
	Token        string   `json:"token"`
	Repository   string   `json:"repository"`
	Repositories []string `json:"repositories"`
}

type S3Result struct {
	Key      string `json:"access_key_id"`
	Secret   string `json:"secret_access_key"`
	Session  string `json:"session_token"`
	Bucket   string `json:"bucket"`
	Prefix   string `json:"prefix"`
	Endpoint string `json:"endpoint"`
	Region   string `json:"region"`
	Access   string `json:"access"`
}

type Result struct {
	Kind    string    `json:"kind,omitempty"`
	Expires time.Time `json:"expires_at"`
	*GitHubResult
	*S3Result
}

type Provider interface {
	Issue(context.Context, Decision) (Result, error)
}

var upstream = errors.New("credential provider failed")
var notFound = errors.New("repository not found")
var notInstalled = errors.New("app not installed")

func provider(b Backend) (Provider, error) {
	if b.Kind == "github-app" {
		if b.API == "" {
			b.API = "https://api.github.com"
		}
		// Legacy deployments supply a mounted file. Keep offline policy commands
		// independent of the file and never include its contents in an error.
		pem := []byte(b.PrivateKey)
		if !strings.Contains(b.PrivateKey, "-----BEGIN ") {
			var err error
			pem, err = os.ReadFile(b.PrivateKey)
			if err != nil {
				return nil, errors.New("cannot read GitHub App private key file")
			}
		}
		k, e := jwt.ParseRSAPrivateKeyFromPEM(pem)
		if e != nil || !endpoint(b.API) || b.AppID <= 0 {
			return nil, errors.New("invalid GitHub App configuration")
		}
		return &githubApp{strings.TrimRight(b.API, "/"), b.AppID, k, clientHTTP()}, nil
	}
	if b.S3Endpoint == "" {
		b.S3Endpoint = b.Endpoint
	}
	if b.Kind != "s3-sts" || !endpoint(b.Endpoint) || !endpoint(b.S3Endpoint) || b.Role == "" || b.Region == "" || b.Key == "" || b.Secret == "" {
		return nil, errors.New("invalid STS configuration")
	}
	cli := sts.New(sts.Options{Region: b.Region, BaseEndpoint: aws.String(b.Endpoint), Credentials: credentials.NewStaticCredentialsProvider(b.Key, b.Secret, ""), HTTPClient: clientHTTP(), RetryMaxAttempts: 2})
	return &storage{cli, b.Role, b.S3Endpoint, b.Region}, nil
}

type githubApp struct {
	base   string
	id     int64
	key    *rsa.PrivateKey
	client *http.Client
}

func (g *githubApp) call(ctx context.Context, method, path, bearer string, input, output any) error {
	var body io.Reader
	if input != nil {
		data, e := json.Marshal(input)
		if e != nil {
			return upstream
		}
		body = bytes.NewReader(data)
	}
	req, e := http.NewRequestWithContext(ctx, method, g.base+path, body)
	if e != nil {
		return upstream
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Content-Type", "application/json")
	res, e := g.client.Do(req)
	if e != nil {
		return upstream
	}
	defer res.Body.Close()
	if res.StatusCode == 404 && method == "GET" {
		return notInstalled
	}
	if res.StatusCode == 422 || res.StatusCode == 404 {
		return notFound
	}
	if res.StatusCode/100 != 2 || json.NewDecoder(io.LimitReader(res.Body, 2<<20)).Decode(output) != nil {
		return upstream
	}
	return nil
}

func (g *githubApp) Issue(ctx context.Context, d Decision) (Result, error) {
	if d.Kind != "github-app" || len(d.Repos) == 0 || len(d.Permissions) == 0 {
		return Result{}, denied
	}
	now := time.Now()
	auth, e := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.RegisteredClaims{Issuer: strconv.FormatInt(g.id, 10), IssuedAt: jwt.NewNumericDate(now.Add(-time.Minute)), ExpiresAt: jwt.NewNumericDate(now.Add(8 * time.Minute))}).SignedString(g.key)
	if e != nil {
		return Result{}, upstream
	}
	var install struct{ ID int64 }
	if e = g.call(ctx, "GET", "/orgs/"+d.Owner+"/installation", auth, nil, &install); e != nil {
		return Result{}, e
	}
	if install.ID <= 0 {
		return Result{}, upstream
	}
	names := make([]string, len(d.Repos))
	for i, n := range d.Repos {
		names[i] = strings.TrimPrefix(n, d.Owner+"/")
	}
	payload := map[string]any{"repositories": names, "permissions": d.Permissions}
	var out struct {
		Token   string
		Expires time.Time `json:"expires_at"`
	}
	if e = g.call(ctx, "POST", fmt.Sprintf("/app/installations/%d/access_tokens", install.ID), auth, payload, &out); e != nil {
		return Result{}, e
	}
	if out.Token == "" || !out.Expires.After(now) {
		return Result{}, upstream
	}
	return Result{Kind: d.Kind, Expires: out.Expires.UTC(), GitHubResult: &GitHubResult{out.Token, d.target(), d.Repos}}, nil
}

type storage struct {
	client                 *sts.Client
	role, endpoint, region string
}

func sessionPolicy(d Decision) (string, string, error) {
	arn := "arn:aws:s3:::" + d.Bucket
	var statements []map[string]any
	var actions []string
	access := "list"
	switch d.Permissions["objects"] {
	case "write":
		actions = append(actions, "s3:PutObject", "s3:AbortMultipartUpload")
		access = "read-write"
		fallthrough
	case "read":
		actions = append(actions, "s3:GetObject")
		if access == "list" {
			access = "read"
		}
	}
	if len(actions) > 0 {
		statements = append(statements, map[string]any{"Effect": "Allow", "Action": actions, "Resource": arn + "/" + d.Prefix + "*"})
	}
	if d.Permissions["bucket"] == "list" {
		statements = append(statements, map[string]any{"Effect": "Allow", "Action": "s3:ListBucket", "Resource": arn, "Condition": map[string]any{"StringLike": map[string]string{"s3:prefix": d.Prefix + "*"}}})
	}
	if len(statements) == 0 || d.Prefix == "" {
		return "", "", denied
	}
	b, err := json.Marshal(map[string]any{"Version": "2012-10-17", "Statement": statements})
	if err != nil || len(b) > 2048 {
		return "", "", denied
	}
	return string(b), access, nil
}

func (s *storage) Issue(ctx context.Context, d Decision) (Result, error) {
	if d.Kind != "s3-sts" {
		return Result{}, denied
	}
	policy, access, e := sessionPolicy(d)
	if e != nil {
		return Result{}, e
	}
	buf := make([]byte, 12)
	rand.Read(buf)
	out, e := s.client.AssumeRole(ctx, &sts.AssumeRoleInput{RoleArn: aws.String(s.role), RoleSessionName: aws.String("warrant-" + hex.EncodeToString(buf)), DurationSeconds: aws.Int32(int32(d.Duration / time.Second)), Policy: &policy})
	if e != nil || out.Credentials == nil {
		return Result{}, upstream
	}
	c := out.Credentials
	res := &S3Result{aws.ToString(c.AccessKeyId), aws.ToString(c.SecretAccessKey), aws.ToString(c.SessionToken), d.Bucket, d.Prefix, s.endpoint, s.region, access}
	if res.Key == "" || res.Secret == "" || res.Session == "" || c.Expiration == nil || !c.Expiration.After(time.Now()) {
		return Result{}, upstream
	}
	return Result{Kind: d.Kind, Expires: c.Expiration.UTC(), S3Result: res}, nil
}
