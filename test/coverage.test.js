import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { CredentialShield, applyShapeRules, resolveConfig } from '../lib/shield.js'

function fixture() {
  const dir = mkdtempSync(join(tmpdir(), 'credential-shield-extra-'))
  writeFileSync(join(dir, '.credentials.yaml'), [
    'version: 1',
    'refs:',
    '  KEYSTORE_PASS: correct-horse-battery',
    '  CUSTOM_TOKEN: "Zx9!qP2#Lm"',
    '  FOUR_CHAR: "9xQ2"',
    'records:',
    '',
  ].join('\n'))
  return dir
}

function makeShield(extra = {}) {
  const dshHome = fixture()
  const shield = new CredentialShield({
    config: resolveConfig({ minLength: 4, ...extra }),
    env: {},
    dshHome,
    cwd: dshHome,
  })
  return { shield, dshHome }
}

test('credential values of any shape are redacted when they come from refs', () => {
  const { shield } = makeShield()
  assert.equal(shield.redactText('pass=correct-horse-battery').text, 'pass=[REDACTED:KEYSTORE_PASS]')
  assert.equal(shield.redactText('token Zx9!qP2#Lm here').text, 'token [REDACTED:CUSTOM_TOKEN] here')
  // The rule is driven by the stored value, not by an sk- prefix.
  assert.equal(shield.redactText('pin is 9xQ2').text, 'pin is [REDACTED:FOUR_CHAR]')
})

test('short explicit credentials are gated by minLength', () => {
  const dshHome = fixture()
  const shield = new CredentialShield({
    config: resolveConfig({ minLength: 6 }),
    env: {},
    dshHome,
    cwd: dshHome,
  })
  const result = shield.redactText('pin is 9xQ2')
  assert.equal(result.hits.size, 0)
  assert.equal(result.text, 'pin is 9xQ2')
})

test('SSH PEM, PGP, PuTTY PPK, age keys, and unclosed PEM blocks are redacted', () => {
  const dash = '-'.repeat(5)
  const samples = {
    openssh: `${dash}BEGIN OPENSSH PRIVATE KEY${dash}\nb3BlbnNzaC1rZXktdjEAAAAA\n${dash}END OPENSSH PRIVATE KEY${dash}`,
    rsa: `${dash}BEGIN RSA PRIVATE KEY${dash}\nMIIEowIBAAKC\n${dash}END RSA PRIVATE KEY${dash}`,
    encrypted: `${dash}BEGIN ENCRYPTED PRIVATE KEY${dash}\nMIIE\n${dash}END ENCRYPTED PRIVATE KEY${dash}`,
    truncated: `${dash}BEGIN OPENSSH PRIVATE KEY${dash}\nunterminated-body`,
    pgp: `${dash}BEGIN PGP PRIVATE KEY BLOCK${dash}\nlQOY\n${dash}END PGP PRIVATE KEY BLOCK${dash}`,
    pgpTruncated: `${dash}BEGIN PGP PRIVATE KEY BLOCK${dash}\nlQOY`,
    ppk: 'PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nPrivate-Lines: 1\nAAAAIHh4eHh4\nPrivate-MAC: deadbeef',
    ppkTruncated: 'PuTTY-User-Key-File-2: ssh-rsa\nEncryption: none\nPrivate-Lines: 1\nAAAA',
    age: 'AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ',
  }
  for (const [name, sample] of Object.entries(samples)) {
    const hits = new Map()
    const out = applyShapeRules(sample, (label, count = 1) => hits.set(label, (hits.get(label) || 0) + count))
    assert.ok(hits.size > 0, `expected hit for ${name}`)
    assert.ok(out.includes('[REDACTED:private-key]'), `expected placeholder for ${name}, got ${out}`)
    assert.equal(out.includes('BEGIN OPENSSH'), false)
    assert.equal(out.includes('BEGIN RSA'), false)
    assert.equal(out.includes('BEGIN ENCRYPTED'), false)
    assert.equal(out.includes('BEGIN PGP'), false)
    assert.equal(out.includes('PuTTY-User-Key-File'), false)
    assert.equal(out.includes('AGE-SECRET-KEY'), false)
  }
})

test('SSH public keys and config stay readable; private key reads are blocked by the guard', () => {
  const { shield } = makeShield()
  const pub = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl user@host'
  assert.equal(applyShapeRules(pub, () => {}), pub)
  assert.equal(shield.guardTool({ name: 'bash', arguments: { command: 'cat ~/.ssh/id_rsa' } }) !== undefined, true)
  assert.equal(shield.guardTool({ name: 'bash', arguments: { command: 'base64 ~/.ssh/custom_private_key' } }) !== undefined, true)
  assert.equal(shield.guardTool({ name: 'bash', arguments: { command: 'python3 -c "print(open(\'/home/x/.ssh/key\').read())"' } }) !== undefined, true)
  assert.equal(shield.guardTool({ name: 'read', arguments: { file_path: '/home/x/.ssh/custom_private_key' } }) !== undefined, true)
  assert.equal(shield.guardTool({ name: 'bash', arguments: { command: 'ssh -i ~/.ssh/id_rsa user@host' } }), undefined)
  assert.equal(shield.guardTool({ name: 'bash', arguments: { command: 'ssh -i ~/.ssh/custom_private_key user@host cat /etc/hosts' } }), undefined)
  assert.equal(shield.guardTool({ name: 'bash', arguments: { command: 'cat ~/.ssh/id_rsa.pub' } }), undefined)
  assert.equal(shield.guardTool({ name: 'bash', arguments: { command: 'ls ~/.ssh/' } }), undefined)
  assert.equal(shield.guardTool({ name: 'read', arguments: { file_path: '/home/x/.ssh/id_ed25519.pub' } }), undefined)
  assert.equal(shield.guardTool({ name: 'bash', arguments: { command: 'ssh-keygen -y -f ~/.ssh/my_key' } }), undefined)
  assert.equal(shield.guardTool({ name: 'bash', arguments: { command: 'echo .credentials.yaml' } }) !== undefined, true)
})

test('cleanup', () => {
  const { dshHome } = makeShield()
  rmSync(dshHome, { recursive: true, force: true })
})
