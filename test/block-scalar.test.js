import test from 'node:test'
import assert from 'node:assert/strict'
import { parseReferences } from '../lib/shield.js'

test('refs parse YAML block scalars for multi-line secrets', () => {
  const refs = parseReferences([
    'version: 1',
    'refs:',
    '  PLAIN_KEY: plain-value',
    '  SSH_KEY: |',
    '    line-one',
    '    line-two',
    '  NEXT_KEY: next-value',
    'records:',
    '  ignored: yes',
  ].join('\n'))
  assert.equal(refs.get('PLAIN_KEY'), 'plain-value')
  assert.equal(refs.get('SSH_KEY'), 'line-one\nline-two')
  assert.equal(refs.get('NEXT_KEY'), 'next-value')
  assert.equal(refs.has('ignored'), false)
})
