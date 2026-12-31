# Warrant

Warrant exchanges a workload's OIDC token for short-lived GitHub App installation credentials or an S3 STS session. A job asks for a named grant. The server decides the target, scope and permissions from the verified identity and operator policy. The job talks directly to GitHub or object storage.

## Try a policy locally

Use Go 1.26 or later. The policy commands run offline without backend credentials.

```sh
go build -o warrant .
./warrant --config examples/warrant.yaml policy explain
./warrant --config examples/warrant.yaml policy check examples/cases.yaml
./warrant --config examples/warrant.yaml policy test \
  --issuer actions --grant buildkit --repository example/demo \
  --repository-owner-id 123456 --repository-id 654321 \
  --event-name push --ref refs/heads/dev --ref-protected true
```

The example grants `bucket:list,objects:write` on `buildkit/repos/654321/`.
Change `--event-name` to `pull_request` to see read access. The CLI takes
simulated claims. The HTTP server takes them only from a verified token.

## Configure the service

Copy [the example](examples/warrant.yaml) to `warrant.yaml`. Replace all
sample identities and endpoints. Remove unused issuers, backends and rules.
Supply secrets via the environment and run `./warrant --config warrant.yaml serve`.
The default listener is HTTP on port 8080. Terminate TLS at a trusted reverse
proxy, restrict access to the listener and keep request and response bodies
out of proxy logs. Restart after configuration or credential changes.

- **issuers** names trusted GitHub Actions and Kubernetes identity sources.
  Each has a unique issuer URL and an explicit audience. Use RS256 keys.
  Unless overridden, the JWKS path is `/.well-known/jwks` for GitHub and
  `/openid/v1/jwks` for Kubernetes. Use a dedicated audience. A configured
  `token_file` is read on each JWKS fetch. Point it only at a trusted key service.
- **backends** names the configured issuers of downstream credentials.
  A GitHub App needs an app ID, a PEM private key and installation in the
  target organization. Set `private_key` to a mounted PEM file path or the PEM
  text. The server reads a file only on startup. Its optional `api_base` defaults to the public API.
  An S3 backend needs STS credentials, the STS `endpoint`, `region` and
  `role_arn`. Set `s3_endpoint` when clients use a different data endpoint.
  HTTPS is required except for local loopback testing.
- **policy** binds a named identity source to a backend. The backend's
  `kind` determines the valid target and permission vocabulary.

Values can use `${env:NAME}` or `${env:NAME:-default}`. Unknown fields,
duplicate rule names and mixed legacy/named configurations are rejected.

## Conditional grants

```yaml
- name: buildkit
  issuer: actions
  match:
    repository_owner_id: "123456"
  grant:
    backend: storage
    bucket: buildkit
    prefix: "repos/{{ repository_id }}/"
    duration: 1h
    permissions:
      - allow: {objects: read, bucket: list}
      - allow: {objects: write}
        when:
          event_name: push
          ref: refs/heads/*
          ref_protected: true
```

All specified fields of `match` must match. Each permission block has an
optional `when` using the same evaluator. Matching blocks contribute the union
of their permissions. Write subsumes read. An empty result denies issuance.
An omitted grant name works only when the server has one rule.

GitHub rules must pin `repository_owner_id` or `repository_owner`. Prefer
immutable numeric IDs. Conditions also include `repository` (owner/name),
`repository_id`, `event_name`, `ref`, `ref_protected` and the fields of
`workflow` (owner, repository, path, ref) from `job_workflow_ref`. Matching
is exact except for a terminal `/*` on the top-level ref in named policies.
A missing protection claim never satisfies a protection condition.
Check what your branch rules actually enforce before relying on that signal.
Kubernetes rules require both `namespace` and `serviceaccount` and verify
them against the signed subject.

Templates support the repository, repository_name, repository_owner,
repository_id and repository_owner_id fields. Use bare repository names for
GitHub targets. Each S3 prefix must end in a slash and consist of safe path
segments. Missing template inputs fail closed.

### GitHub App

Set `repository` or `repositories` and permission levels such as
`contents: read` and `pull_requests: write`. The target organization comes
from the backend's `org` or the rule's matched owner name. The installation
must already have access to the requested repositories and permissions.
Check the returned targets before publishing anything.

### S3 STS

| Permission | Actions on the scoped prefix |
| --- | --- |
| objects read | GetObject |
| objects write | GetObject, PutObject, AbortMultipartUpload |
| bucket list | ListBucket constrained by s3:prefix |

No grant includes object deletion. Write allows replacement of existing
objects. Configure the broker principal to assume only the designated role.
Restrict the role's base permissions to the cache bucket and intended actions.
Only the broker should be able to assume that role. A compromised broker can
request up to its full scope. Keep unrelated trust domains separate.

Each request supplies a narrower inline session policy to AssumeRole.
Use a provider that enforces session policies. Check cross-prefix access,
multipart, refresh and denied deletes before onboarding a backend. Review
bucket policies separately, especially public reads and independent write
grants. The default session is one hour. Configure 15 minutes to 12 hours,
within the provider's role limit. Running jobs must finish before expiration
or obtain another session. Credentials passed to a build are static.

## GitHub Actions

Pin the Action to a reviewed commit and use a trusted URL and audience.
Keep the credentials scoped to the consuming step.

```yaml
permissions:
  contents: read
  id-token: write
steps:
  - uses: lesomnus/warrant@<commit-sha>
    id: cache
    with:
      url: https://warrant.example.org
      audience: warrant
      grant: buildkit

  - name: Build
    env:
      AWS_ACCESS_KEY_ID: ${{ steps.cache.outputs.access_key_id }}
      AWS_SECRET_ACCESS_KEY: ${{ steps.cache.outputs.secret_access_key }}
      AWS_SESSION_TOKEN: ${{ steps.cache.outputs.session_token }}
      AWS_REGION: ${{ steps.cache.outputs.region }}
      CACHE_ENDPOINT: ${{ steps.cache.outputs.endpoint }}
      CACHE_BUCKET: ${{ steps.cache.outputs.bucket }}
      CACHE_PREFIX: ${{ steps.cache.outputs.prefix }}
      CACHE_ACCESS: ${{ steps.cache.outputs.access }}
    run: ./build.sh
```

For BuildKit, pass the returned bucket, endpoint URL, region, prefix and
credentials to the S3 cache importer. Add the exporter only for
`read-write`. A remote buildkitd does not automatically inherit the
runner's AWS environment. Use a trusted isolated builder, avoid shell
tracing and keep credentials out of build args, images and logs. Use a
fresh prefix for migration. Update cache GC and metrics to scan each
repository's manifests and blobs before retiring the old layout.

For a GitHub grant, use `steps.<id>.outputs.token` and `repository`.
The optional `export` input sets a named environment variable for subsequent
steps only for GitHub tokens. The Action requires a runner supporting Node 24.

## HTTP and migration

- `POST /v1/exchange` accepts JSON with `oidc_token` and `grant`, or a
  Bearer token and a `grant` query parameter. Never put the token in the URL.
  Success includes `kind` and `expires_at` plus the following fields.
  - `github-app` returns `token`, `repository` (comma-separated targets)
    and `repositories` (an array).
  - `s3-sts` returns `access_key_id`, `secret_access_key`, `session_token`,
    `bucket`, `prefix`, `endpoint`, `region` and `access`.
- `POST /token` preserves the GitHub-only response without a type tag.
  The Action accepts an explicit endpoint for existing callers. A base URL
  selects the versioned endpoint. Keep site-specific defaults in a wrapper.
- `GET /healthz` checks HTTP liveness only.

Legacy YAML with top-level `github`, `audience`, optional `issuer`,
`jwks_url`, `org` (or `github.org`) and optional `kubernetes` is translated
at load time. Legacy policy `kind` selects the caller. Flat GitHub permissions
become one unconditional allow block. Legacy refs retain exact matching.
Run the existing cases before switching traffic. Give implicit callers an
explicit grant before adding a second rule. Roll back by directing clients
to the previous endpoint and switching caches to read-only mode.

## Tests

```sh
go test -race ./...
go vet ./...
node --test action.test.js
```

The tests use local keys, mock providers and synthetic identities.

For a live STS test, use a disposable path-style bucket. Limit the test role
to that bucket's `repos/*` objects and scoped listing. Allow the test principal
to assume the role. Set `WARRANT_TEST_STS` and `WARRANT_TEST_S3` to the two
endpoints, `WARRANT_TEST_REGION`, `WARRANT_TEST_BUCKET`, `WARRANT_TEST_ROLE`
(role ARN), and supply `WARRANT_TEST_KEY_ID` and `WARRANT_TEST_SECRET` through
the test environment. Run `go test -run '^TestLiveSTS$' -count=1 -v`. It
writes a randomly named probe, checks readback and denied operations, and
leaves the probe for the bucket owner to remove. Never use production data.
