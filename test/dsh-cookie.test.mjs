/**
 * DSH cookie exchange: both DSH ≤0.3 (`connection.authenticatedUrl`) and
 * DSH 0.4+ (`webserver/entry-url` collected by the gate) must end up as the
 * same local token exchange.
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import { normalizeConfig } from '../lib/config.js'
import { createDshCookieMinter } from '../lib/dsh-cookie.js'

async function startUpstream() {
  const requests = []
  const server = http.createServer((req, res) => {
    requests.push({ url: req.url, host: req.headers.host })
    res.writeHead(302, {
      location: '/',
      'set-cookie': 'dsh-auth-test=abc; Max-Age=3600; Path=/',
    })
    res.end()
  })
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  return {
    port: server.address().port,
    requests,
    close: () => new Promise((resolve) => server.close(resolve)),
  }
}

function configFor(port) {
  return normalizeConfig({ upstream: `http://127.0.0.1:${port}`, upstreamTimeoutMs: 1000 })
}

test('DSH 0.4+: getEntryUrl from webserver/entry-url is exchanged for the dsh-auth cookie', async (t) => {
  const upstream = await startUpstream()
  t.after(() => upstream.close())
  let askedFor
  const minter = createDshCookieMinter({
    cfg: configFor(upstream.port),
    getConnection: () => ({}),
    getEntryUrl: (baseUrl) => {
      askedFor = baseUrl
      return `http://127.0.0.1:${upstream.port}/?token=tok%2F1`
    },
    log() {},
  })
  t.after(() => minter.close())

  assert.equal(await minter.mint('dsh.frankfurtlin.top'), 'dsh-auth-test=abc')
  assert.equal(askedFor, `http://127.0.0.1:${upstream.port}/`)
  assert.deepEqual(upstream.requests, [{ url: '/?token=tok%2F1', host: 'dsh.frankfurtlin.top' }])
})

test('DSH ≤0.3: authenticatedUrl still takes precedence over getEntryUrl', async (t) => {
  const upstream = await startUpstream()
  t.after(() => upstream.close())
  const minter = createDshCookieMinter({
    cfg: configFor(upstream.port),
    getConnection: () => ({
      authenticatedUrl: (baseUrl) => `${baseUrl}?token=legacy`,
    }),
    getEntryUrl: () => {
      throw new Error('getEntryUrl must not be used when authenticatedUrl exists')
    },
    log() {},
  })
  t.after(() => minter.close())

  assert.equal(await minter.mint('legacy.example'), 'dsh-auth-test=abc')
  assert.deepEqual(upstream.requests, [{ url: '/?token=legacy', host: 'legacy.example' }])
})

test('neither entry URL source fails loudly instead of pretending to be signed in', async () => {
  const minter = createDshCookieMinter({
    cfg: configFor(1),
    getConnection: () => ({}),
    getEntryUrl: () => undefined,
    log() {},
  })
  try {
    await assert.rejects(
      () => minter.mint('dsh.frankfurtlin.top'),
      /connection 服务不可用，无法交换 DSH Cookie/,
    )
  } finally {
    minter.close()
  }
})
