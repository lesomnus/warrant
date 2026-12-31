const test = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const { tmpdir } = require('node:os')
const { run } = require('./action')

test('OIDC exchange and output isolation', async t => {
  const dir = fs.mkdtempSync(path.join(tmpdir(), 'warrant-'))
  t.after(() => fs.rmSync(dir, { recursive: true }))
  const env = {
    INPUT_URL: 'https://warrant.example.org', INPUT_AUDIENCE: 'ci', INPUT_GRANT: 'build',
    ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'test', ACTIONS_ID_TOKEN_REQUEST_URL: 'https://issuer.example.org/id?job=1',
    GITHUB_OUTPUT: path.join(dir, 'out'), GITHUB_ENV: path.join(dir, 'env')
  }
  const masked = []
  t.mock.method(console, 'log', x => masked.push(x))
  let data = { kind: 's3-sts', access_key_id: 'id', secret_access_key: 'secret', session_token: 'session',
    bucket: 'cache', prefix: 'repos/1/', region: 'test', endpoint: 'https://storage.example.org',
    access: 'read', expires_at: '2030-01-01T00:00:00Z' }
  t.mock.method(global, 'fetch', async (url, opts) => {
    assert.equal(opts.redirect, 'error')
    if (url.hostname === 'issuer.example.org') {
      assert.equal(url.searchParams.get('audience'), 'ci')
      return Response.json({ value: 'jobtoken' })
    }
    assert.equal(url.pathname, env.INPUT_URL.endsWith('/token') ? '/token' : '/v1/exchange')
    assert.deepEqual(JSON.parse(opts.body), { oidc_token: 'jobtoken', grant: 'build' })
    return Response.json(data)
  })
  await run(env)
  assert.deepEqual(masked, ['jobtoken', 'id', 'secret', 'session'].map(v => '::add-mask::' + v))
  assert.match(fs.readFileSync(env.GITHUB_OUTPUT, 'utf8'), /access=read\n/)
  assert.ok(!fs.existsSync(env.GITHUB_ENV))
  await assert.rejects(run({ ...env, INPUT_EXPORT: 'TOKEN' }))
  env.INPUT_URL += '/token'
  env.INPUT_EXPORT = 'DEPLOY_TOKEN'
  data = { token: 'short', repository: 'org/repo', expires_at: data.expires_at }
  await run(env)
  assert.equal(fs.readFileSync(env.GITHUB_ENV, 'utf8'), 'DEPLOY_TOKEN=short\n')
  await assert.rejects(run({ ...env, INPUT_EXPORT: 'GITHUB_TOKEN' }))
  await assert.rejects(run({ ...env, ACTIONS_ID_TOKEN_REQUEST_TOKEN: '' }))
  data.repository += '\nother=bad'
  await assert.rejects(run(env))
})
