import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  CredentialShield,
  RedactingAdapter,
  collectRecordSecrets,
  parseDotEnv,
  parseReferences,
  resolveConfig,
  applyShapeRules,
} from '../lib/shield.js'
import { apply } from '../index.js'

function tempHome() {
  const dir = mkdtempSync(join(tmpdir(), 'credential-shield-'))
  writeFileSync(join(dir, '.credentials.yaml'), [
    'version: 1',
    'refs:',
    '  DEMO_API_KEY: sk-demo-1234567890abcdef',
    '  SHORT_PASS: abc123',
    '  URLISH: "p@ss/word+123"',
    'records:',
    '  demo/record:',
    '    kind: grant',
    '    payload:',
    '      secret: record-secret-value-777',
    '      directory: http://127.0.0.1:8080',
    '      expiresAt: "2099-01-01T00:00:00Z"',
    '',
  ].join('\n'))
  return dir
}

function makeShield(overrides = {}) {
  const dshHome = overrides.dshHome ?? tempHome()
  const config = resolveConfig({
    extraSecrets: [{ name: 'EXTRA_KEY', value: 'extra-secret-value-555' }],
    ...overrides.config,
  })
  const env = {
    OTHER_TOKEN: 'env-secret-value-999',
    PATH: '/usr/bin',
    MAX_TOKENS: '100000',
    SSH_AUTH_SOCK: '/tmp/ssh-agent.sock',
    ...overrides.env,
  }
  return { shield: new CredentialShield({ config, env, dshHome, cwd: dshHome }), dshHome }
}

test('parseReferences and parseDotEnv handle the DSH credential file shape', () => {
  const refs = parseReferences([
    'version: 1',
    'refs:',
    '  INFRON_API_KEY: sk-test-value-1234567890',
    '  QUOTED: "value with spaces"',
    "  SINGLE: 'it''s here'",
    'records:',
    '  something: ignored',
  ].join('\n'))
  assert.equal(refs.get('INFRON_API_KEY'), 'sk-test-value-1234567890')
  assert.equal(refs.get('QUOTED'), 'value with spaces')
  assert.equal(refs.get('SINGLE'), "it's here")
  assert.equal(refs.has('something'), false)
  const dotenv = parseDotEnv('A=1\nexport B="two words"\n# comment\nBAD\n')
  assert.equal(dotenv.get('A'), '1')
  assert.equal(dotenv.get('B'), 'two words')
})

test('record extraction picks secret fields and skips metadata', () => {
  const values = collectRecordSecrets({
    kind: 'grant',
    payload: {
      secret: 'record-secret-value-777',
      directory: 'http://127.0.0.1:8080',
      expiresAt: '2099-01-01T00:00:00Z',
      credentials: { abc: { deviceId: 'device-id-1234567', token: 'nested-token-123456' } },
      env: [{ name: 'PROVIDER_API_KEY', value: 'provider-key-123456' }],
    },
  }, 6)
  const found = values.map(entry => `${entry.label}:${entry.value}`)
  assert.ok(found.some(value => value.includes('record-secret-value-777')))
  assert.ok(found.some(value => value.includes('nested-token-123456')))
  assert.ok(found.some(value => value.includes('provider-key-123456')))
  assert.equal(found.some(value => value.includes('127.0.0.1')), false)
  assert.equal(found.some(value => value.includes('2099-01-01')), false)
})

test('exact values, encodings, and shape rules are redacted', () => {
  const { shield } = makeShield()
  const secret = 'sk-demo-1234567890abcdef'
  const samples = [
    `plain ${secret} here`,
    `json ${JSON.stringify({ k: secret })}`,
    `enc ${encodeURIComponent('p@ss/word+123')}`,
    `b64 ${Buffer.from(secret).toString('base64')}`,
    `hex ${Buffer.from(secret).toString('hex')}`,
    'Bearer abcdefghijklmnopqrstuvwx',
    'password=supersecret123',
    'token: "another-secret-456"',
    'https://user:super-password@example.test/db',
    'ghp_abcdefghijklmnopqrstuvwxyz0123456789',
    '-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----',
  ]
  for (const sample of samples) {
    const result = shield.redactText(sample)
    assert.ok(result.hits.size > 0, `expected a hit for sample: ${sample.slice(0, 40)}`)
    assert.equal(result.text.includes(secret), false)
    assert.equal(result.text.includes('abcdefghijklmnopqrstuvwx'), false)
    assert.equal(result.text.includes('supersecret123'), false)
    assert.equal(result.text.includes('another-secret-456'), false)
    assert.equal(result.text.includes('super-password'), false)
    assert.equal(result.text.includes('ghp_abcdef'), false)
    assert.equal(result.text.includes('MIIE'), false)
  }
  assert.equal(shield.redactText('extra-secret-value-555').text, '[REDACTED:EXTRA_KEY]')
  assert.equal(shield.redactText('env-secret-value-999').text, '[REDACTED:OTHER_TOKEN]')
  assert.equal(shield.redactText(secret).text, '[REDACTED:DEMO_API_KEY]')
})

test('references, placeholders, and benign values survive shape rules', () => {
  const { shield } = makeShield()
  const safe = [
    'password=$DSH_CRED_DB_PASS',
    'api_key=${DSH_CRED_API_KEY}',
    'token: ${{ secrets.MY_TOKEN }}',
    'Authorization: Bearer $DSH_CRED_TOKEN',
    'password: your_password_here',
    '--ks-pass env:DSH_CRED_KEYSTORE_PASS',
    'MAX_TOKENS=100000',
  ]
  for (const sample of safe) {
    assert.equal(shield.redactText(sample).hits.size, 0, `unexpected redaction: ${sample}`)
  }
  // Re-redaction is idempotent.
  const once = shield.redactText('password=supersecret123').text
  const twice = shield.redactText(once)
  assert.equal(twice.text, once)
  assert.equal(twice.hits.size, 0)
})

test('messages and request envelopes are deep-redacted without mutating frozen input', () => {
  const { shield } = makeShield()
  const message = Object.freeze({
    role: 'assistant',
    content: Object.freeze([
      Object.freeze({ type: 'text', text: 'see sk-demo-1234567890abcdef' }),
      Object.freeze({ type: 'tool-call', id: 'call-1', name: 'bash', arguments: '{"command":"echo sk-demo-1234567890abcdef"}' }),
    ]),
  })
  const toolMessage = Object.freeze({
    role: 'tool',
    content: Object.freeze([
      Object.freeze({ type: 'tool-result', toolCallId: 'call-1', content: Object.freeze([
        Object.freeze({ type: 'text', text: 'env-secret-value-999' }),
      ]) }),
    ]),
  })
  const system = 'token: "another-secret-456" and sk-demo-1234567890abcdef'
  const tools = Object.freeze([{ name: 'demo', description: 'contains extra-secret-value-555', inputSchema: {} }])
  const request = Object.freeze({
    provider: 'p', model: 'm',
    messages: Object.freeze([message, toolMessage]),
    system,
    tools,
    stop: Object.freeze(['sk-demo-1234567890abcdef']),
  })
  const result = shield.sanitizeRequestOptions(request)
  assert.notEqual(result.options, request)
  const json = JSON.stringify(result.options)
  for (const secret of ['sk-demo-1234567890abcdef', 'env-secret-value-999', 'extra-secret-value-555', 'another-secret-456']) {
    assert.equal(json.includes(secret), false, `secret leaked: ${secret}`)
  }
  assert.ok(json.includes('[REDACTED:DEMO_API_KEY]'))
  assert.ok(json.includes('[REDACTED:OTHER_TOKEN]'))
  // Original frozen objects still hold their original content.
  assert.equal(message.content[0].text.includes('sk-demo'), true)
  assert.equal(request.system, system)
})

test('request sanitization fails closed when a secret survives outside rewritten fields', () => {
  const { shield } = makeShield()
  const request = { provider: 'p', model: 'm', messages: [], purpose: 'extra-secret-value-555' }
  assert.throws(() => shield.sanitizeRequestOptions(request), /request blocked/)
})

test('tool guard denies literal credential values and protected file reads', () => {
  const { shield } = makeShield()
  assert.match(shield.guardTool({ name: 'bash', arguments: { command: 'echo sk-demo-1234567890abcdef' } }) ?? '', /credential/)
  assert.match(shield.guardTool({ name: 'bash', arguments: { command: 'cat ~/.dsh/.credentials.yaml' } }) ?? '', /protected credential path/)
  assert.match(shield.guardTool({ name: 'read', arguments: { file_path: '/home/x/.dsh/.credentials.yaml' } }) ?? '', /protected credential path/)
  assert.match(shield.guardTool({ name: 'grep', arguments: { path: '/home/x/.dsh/.credentials.yaml', pattern: 'x' } }) ?? '', /protected credential path/)
  assert.equal(shield.guardTool({ name: 'bash', arguments: { command: 'GH_TOKEN="$DSH_CRED_DEMO_API_KEY" gh secret set NAME --body "$DSH_CRED_DEMO_API_KEY"' } }), undefined)
  assert.equal(shield.guardTool({ name: 'write', arguments: { file_path: 'notes.md', content: 'see .credentials.yaml' } }), undefined)
  assert.equal(shield.guardTool({ name: 'bash', arguments: { command: 'printf "%s" "$DSH_CRED_DEMO_API_KEY" > .env' } }), undefined)
})

test('shell env mapping, prompt text, and record addition', () => {
  const { shield } = makeShield()
  const mapping = shield.shellEnvMapping()
  assert.equal(mapping.get('DSH_CRED_DEMO_API_KEY'), 'DEMO_API_KEY')
  assert.equal(mapping.has('DSH_CRED_SHORT_PASS'), true)
  const prompt = shield.promptText()
  assert.ok(prompt.includes('DSH_CRED_DEMO_API_KEY'))
  assert.equal(prompt.includes('sk-demo-1234567890abcdef'), false)
  shield.setRecordSecrets([{ label: 'secret', value: 'record-secret-value-777' }])
  assert.equal(shield.redactText('record-secret-value-777').text, '[REDACTED:secret]')

  const limited = makeShield({ config: { shell: { include: ['DEMO_API_KEY'] } } })
  assert.deepEqual([...limited.shield.shellEnvMapping().keys()], ['DSH_CRED_DEMO_API_KEY'])
  const excluded = makeShield({ config: { shell: { exclude: ['DEMO_API_KEY'] } } })
  assert.equal(excluded.shield.shellEnvMapping().has('DSH_CRED_DEMO_API_KEY'), false)
})

test('adapter wrapper sanitizes both prepareCall and stream paths', async () => {
  const { shield } = makeShield()
  const seen = []
  const inner = {
    async prepareCall() {
      return {
        model: { id: 'm' },
        stream(options) {
          seen.push(options)
          return (async function* () { yield { type: 'finish', reason: { kind: 'stop' } } })()
        },
      }
    },
    stream(options) {
      seen.push(options)
      return (async function* () { yield { type: 'finish', reason: { kind: 'stop' } } })()
    },
  }
  const wrapper = new RedactingAdapter(inner, shield)
  const call = await wrapper.prepareCall('p', 'm')
  const options = {
    provider: 'p', model: 'm',
    messages: [{ role: 'user', content: [{ type: 'text', text: 'sk-demo-1234567890abcdef' }] }],
  }
  for await (const chunk of call.stream(options)) assert.equal(chunk.type, 'finish')
  for await (const chunk of wrapper.stream(options)) assert.equal(chunk.type, 'finish')
  assert.equal(seen.length, 2)
  for (const captured of seen) {
    assert.equal(JSON.stringify(captured).includes('sk-demo-1234567890abcdef'), false)
    assert.ok(JSON.stringify(captured).includes('[REDACTED:DEMO_API_KEY]'))
  }
})

test('adapter wrapper fails closed on a sanitizer error', async () => {
  const { shield } = makeShield()
  let called = false
  const inner = {
    async prepareCall() {
      return { model: { id: 'm' }, stream() { called = true; return (async function* () {})() } }
    },
  }
  const wrapper = new RedactingAdapter(inner, shield)
  const call = await wrapper.prepareCall('p', 'm')
  const original = shield.sanitizeRequestOptions
  shield.sanitizeRequestOptions = () => { throw new Error('boom') }
  try {
    await assert.rejects(async () => {
      for await (const _chunk of call.stream({ provider: 'p', model: 'm', messages: [] })) {
        // should not yield
      }
    }, /redaction failed/)
    assert.equal(called, false)
  } finally {
    shield.sanitizeRequestOptions = original
  }
})

test('plugin apply wires hooks and wraps adapters on a fake Cordis context', async () => {
  const dshHome = tempHome()
  const seen = []
  const inner = {
    providerInfo: p => ({ id: p, name: p }),
    async prepareCall() {
      return {
        model: { id: 'm' },
        stream(options) { seen.push(options); return (async function* () { yield { type: 'finish', reason: { kind: 'stop' } } })() },
      }
    },
    stream(options) { seen.push(options); return (async function* () { yield { type: 'finish', reason: { kind: 'stop' } } })() },
  }
  const registry = new Map([['p', { adapter: inner }]])
  const handlers = new Map()
  const effects = []
  const logs = []
  const sub = {
    effect() {},
    on() { return () => {} },
  }
  const ctx = {
    logger: { debug: m => logs.push(m), info: m => logs.push(m), warn: m => logs.push(m) },
    get(name) { return name === 'llm' ? { adapters: registry } : undefined },
    on(name, handler) {
      handlers.set(name, handler)
      return () => {}
    },
    effect(fn) {
      const dispose = fn()
      if (typeof dispose === 'function') effects.push(dispose)
      return () => {}
    },
    inject() { return undefined },
  }
  const previousHome = process.env.DSH_HOME
  process.env.DSH_HOME = dshHome
  try {
    apply(ctx, { extraSecrets: [{ name: 'EXTRA_KEY', value: 'extra-secret-value-555' }] })
  } finally {
    if (previousHome === undefined) delete process.env.DSH_HOME
    else process.env.DSH_HOME = previousHome
  }
  assert.equal(registry.get('p').adapter instanceof RedactingAdapter, true)
  const hook = handlers.get('agent/pre-step')
  const decision = await hook({}, async () => ({
    kind: 'enter',
    messages: [{ role: 'user', content: [{ type: 'text', text: 'sk-demo-1234567890abcdef' }] }],
  }))
  assert.ok(JSON.stringify(decision).includes('[REDACTED:DEMO_API_KEY]'))
  assert.equal(JSON.stringify(decision).includes('sk-demo-1234567890abcdef'), false)

  const post = handlers.get('tools/post-execute')
  const postDecision = await post({ name: 'bash' }, { content: [{ type: 'text', text: 'extra-secret-value-555' }] }, async () => ({ kind: 'accept' }))
  assert.ok(JSON.stringify(postDecision).includes('[REDACTED:EXTRA_KEY]'))

  assert.equal(registry.get('p').adapter instanceof RedactingAdapter, true)
  for (const dispose of effects) dispose()
  // After hook cleanup the adapter should be restored by the plugin effect.
  assert.equal(registry.get('p').adapter, inner)
  rmSync(dshHome, { recursive: true, force: true })
})

test('applyShapeRules reports labels without exposing the value', () => {
  const hits = new Map()
  const output = applyShapeRules('token=abcdefghijk', (label, n = 1) => hits.set(label, (hits.get(label) ?? 0) + n))
  assert.equal(output, 'token=[REDACTED:secret]')
  assert.equal(hits.get('secret'), 1)
})
