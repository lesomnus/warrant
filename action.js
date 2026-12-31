'use strict'
const { appendFileSync } = require('node:fs')

function mask(value) {
  if (typeof value !== 'string' || !value || /[\r\n\0]/.test(value)) throw Error('Invalid credential')
  console.log('::add-mask::' + value.replaceAll('%', '%25'))
}

async function request(url, options) {
  const res = await fetch(url, { ...options, redirect: 'error', signal: AbortSignal.timeout(30000) })
  if (!res.ok) throw Error('Exchange failed with HTTP ' + res.status)
  return res.json()
}

async function run(env) {
  if (!env.ACTIONS_ID_TOKEN_REQUEST_URL || !env.ACTIONS_ID_TOKEN_REQUEST_TOKEN)
    throw Error('The job needs id-token: write')
  if (!env.INPUT_URL || !env.INPUT_AUDIENCE) throw Error('url and audience are required')
  const target = new URL(env.INPUT_URL)
  if (target.protocol !== 'https:' || target.username || target.password || target.search || target.hash)
    throw Error('Use a trusted HTTPS endpoint')
  const variable = env.INPUT_EXPORT || ''
  if (variable && (!/^[a-z_][a-z0-9_]*$/i.test(variable) || /^(GITHUB_|RUNNER_|CI$|NODE_OPTIONS$)/i.test(variable)))
    throw Error('Invalid export name')
  if (!/\/(token|v1\/exchange)$/.test(target.pathname))
    target.pathname = target.pathname.replace(/\/$/, '') + '/v1/exchange'
  const oidc = new URL(env.ACTIONS_ID_TOKEN_REQUEST_URL)
  oidc.searchParams.set('audience', env.INPUT_AUDIENCE)
  const { value } = await request(oidc, {
    headers: { Authorization: 'Bearer ' + env.ACTIONS_ID_TOKEN_REQUEST_TOKEN }
  })
  mask(value)
  const result = await request(target, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ oidc_token: value, grant: env.INPUT_GRANT || '' })
  })
  const fields = ['kind', 'expires_at']
  if (!result.kind && result.token) result.kind = 'github-app'
  if (result.kind === 'github-app') {
    mask(result.token)
    fields.push('token', 'repository')
  } else if (result.kind === 's3-sts') {
    if (variable) throw Error('export requires a GitHub credential')
    for (const key of ['access_key_id', 'secret_access_key', 'session_token']) {
      mask(result[key])
      fields.push(key)
    }
    fields.push('bucket', 'endpoint', 'region', 'prefix', 'access')
  } else throw Error('Unexpected credential type')
  let text = ''
  for (const key of fields) {
    const val = result[key]
    if (typeof val !== 'string' || !val || /[\r\n\0]/.test(val)) throw Error('Invalid output ' + key)
    text += key + '=' + val + '\n'
  }
  appendFileSync(env.GITHUB_OUTPUT, text)
  if (variable) appendFileSync(env.GITHUB_ENV, variable + '=' + result.token + '\n')
}

module.exports = { run }
if (require.main === module) run(process.env).catch(err => {
  console.error(err instanceof TypeError ? 'Unable to contact the identity or credential service' : err.message)
  process.exitCode = 1
})
