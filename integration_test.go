package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/signer/v4"
)

// TestLiveSTS opts in to a disposable, path-style S3 bucket. The operator
// provisions an issuer principal and a role limited to the test bucket.
// Create a fresh prefix per run and leave cleanup to the bucket owner.
func TestLiveSTS(t *testing.T) {
	if os.Getenv("WARRANT_TEST_STS") == "" {
		t.Skip("set WARRANT_TEST_STS to run with a disposable bucket")
	}
	b := Backend{
		Kind: "s3-sts", Endpoint: os.Getenv("WARRANT_TEST_STS"), S3Endpoint: os.Getenv("WARRANT_TEST_S3"),
		Role: os.Getenv("WARRANT_TEST_ROLE"), Region: os.Getenv("WARRANT_TEST_REGION"),
		Key: os.Getenv("WARRANT_TEST_KEY_ID"), Secret: os.Getenv("WARRANT_TEST_SECRET"),
	}
	name := os.Getenv("WARRANT_TEST_BUCKET")
	if !bucket.MatchString(name) || b.S3Endpoint == "" {
		t.Fatal("missing test bucket or S3 endpoint")
	}
	p, e := provider(b)
	if e != nil {
		t.Fatal(e)
	}
	c := configFor(t, sample(t))
	c.Policy[0].Grant.Bucket = name
	c.Policy[0].Grant.Duration = 15 * time.Minute
	var nonce [12]byte
	rand.Read(nonce[:])
	probe := "blobs/warrant-test-" + hex.EncodeToString(nonce[:])
	issue := func(event string) Result {
		d, e := c.simulate(example{Grant: "buildkit", Issuer: "actions", Repository: "example/project", OwnerID: "123456", RepoID: "1", Event: event, Ref: "refs/heads/main", Protected: new(true)})
		if e != nil {
			t.Fatal(e)
		}
		r, e := p.Issue(t.Context(), d)
		if e != nil {
			t.Fatal(e)
		}
		if r.Prefix != "repos/1/" {
			t.Fatal("unexpected prefix")
		}
		return r
	}
	send := func(r Result, method, path string, want int) {
		t.Helper()
		var data []byte
		if method == "PUT" {
			data = []byte("test")
		}
		req, e := http.NewRequestWithContext(t.Context(), method, r.Endpoint+"/"+name+"/"+path+probe, bytes.NewReader(data))
		if e != nil {
			t.Fatal("invalid URL")
		}
		sum := sha256.Sum256(data)
		h := hex.EncodeToString(sum[:])
		req.Header.Set("X-Amz-Content-Sha256", h)
		cred := aws.Credentials{AccessKeyID: r.Key, SecretAccessKey: r.Secret, SessionToken: r.Session}
		if v4.NewSigner().SignHTTP(t.Context(), cred, req, h, "s3", b.Region, time.Now()) != nil {
			t.Fatal("signing failed")
		}
		res, e := clientHTTP().Do(req)
		if e != nil {
			t.Fatal("S3 request failed")
		}
		defer res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("%s %s: got %d, want %d", method, path, res.StatusCode, want)
		}
		if method == "GET" {
			out, e := io.ReadAll(io.LimitReader(res.Body, 5))
			if e != nil || string(out) != "test" {
				t.Fatal("unexpected data")
			}
		}
	}
	writer, reader := issue("push"), issue("pull_request")
	send(writer, "PUT", writer.Prefix, 200)
	send(reader, "GET", reader.Prefix, 200)
	send(reader, "PUT", reader.Prefix, 403)
	send(writer, "PUT", "repos/2/", 403)
	send(writer, "DELETE", writer.Prefix, 403)
	send(reader, "GET", reader.Prefix, 200)
}
