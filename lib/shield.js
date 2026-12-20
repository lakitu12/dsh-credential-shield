/**
 * Core of dsh-credential-shield.
 *
 * Pure Node logic (no @deepseek-ai imports) so the plugin can live in a
 * workspace directory linked into a profile. It keeps two views of the DSH
 * credential store:
 *
 *  - a redaction inventory: exact values from the credential store, records,
 *    and secret-looking environment variables, plus common credential shapes;
 *  - a shell-environment map: credential refs exposed as DSH_CRED_* variables
 *    so supported commands can use a credential without ever printing it.
 *
 * Redaction is one-way and deterministic: a value becomes
 * `[REDACTED:<label>]`. Nothing in this module rehydrates a response and no
 * path ever logs a secret value.
 */
import { readFileSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'

export const DEFAULT_ENV_PREFIX = 'DSH_CRED_'
export const PLACEHOLDER_PREFIX = '[REDACTED:'
export const PLACEHOLDER_SUFFIX = ']'

/** Ordinary credential-file locations that tools should not read directly. */
export const DEFAULT_PROTECTED_PATHS = [
  '.credentials.yaml',
  '.credentials.yml',
  '.ssh/id_rsa',
  '.ssh/id_dsa',
  '.ssh/id_ed25519',
  '.ssh/id_ecdsa',
  '.ssh/id_ed25519_sk',
  '.ssh/id_ecdsa_sk',
  '.gnupg/private-keys-v1.d',
  '.aws/credentials',
  '.npmrc',
  '.netrc',
  '.git-credentials',
  'gcloud/credentials',
  'application_default_credentials',
]

const ENV_PREFIX_RE = /^DSH_ENV_|^DSH_/

const SENSITIVE_SEGMENTS = new Set([
  'KEY',
  'KEYS',
  'APIKEY',
  'APIKEYS',
  'TOKEN',
  'TOKENS',
  'SECRET',
  'SECRETS',
  'PASSWORD',
  'PASSWORDS',
  'PASS',
  'PASSWD',
  'PWD',
  'PASSPHRASE',
  'CREDENTIAL',
  'CREDENTIALS',
  'CRED',
  'AUTH',
  'PRIVATEKEY',
  'SESSIONTOKEN',
  'ACCESSTOKEN',
])

const NON_SECRET_VALUES = new Set([
  'true',
  'false',
  'null',
  'none',
  'undefined',
  'default',
  'example',
  'changeme',
  'password',
  'secret',
  'token',
  'apikey',
  'api-key',
  'grant',
  'bearer',
  'oauth',
  'enabled',
  'disabled',
  'yes',
  'no',
])

const REFERENCE_RE = /^(?:\$|%|!|<|\{\{|\[REDACTED:|env:|file:|secret:)/i
const PLACEHOLDER_WORD_RE = /^(?:your[_-]|example|placeholder|changeme|xxxx|\*\*\*)/i

/** Tools/command words that can bring a protected file's bytes back to the model. */
const READ_VERB_RE = /\b(?:cat|head|tail|less|more|grep|egrep|fgrep|rg|sed|awk|base64|base32|xxd|od|strings|hexdump|python|python3|node|perl|ruby|php|jq|yq|cp|mv|tar|zip|gzip|dd|tee|install|rsync|openssl|gpg)\b/i

export function isPlainObject(value) {
  if (value === null || typeof value !== 'object') return false
  const proto = Object.getPrototypeOf(value)
  return proto === Object.prototype || proto === null
}

export function normalizeLabel(label) {
  const text = String(label ?? 'secret')
    .replace(/[^A-Za-z0-9_.:-]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 48)
  return text.length > 0 ? text : 'secret'
}

export function escapeRegExp(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

function isReferenceValue(value) {
  const text = value.trim()
  if (text.length === 0) return true
  if (REFERENCE_RE.test(text)) return true
  return PLACEHOLDER_WORD_RE.test(text)
}

function isPlaceholder(value) {
  return value.startsWith(PLACEHOLDER_PREFIX)
}

/** Tokens of an environment-like name, used to avoid matching `/MAX_TOKENS/`. */
export function isSensitiveName(name) {
  const raw = String(name ?? '')
  if (raw.length === 0) return false
  const upper = raw
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .toUpperCase()
  if (/(?:^|_)API_?KEYS?(?:_|$)/.test(upper)) return true
  const segments = upper.split(/[^A-Z0-9]+/).filter(Boolean)
  return segments.some(segment => SENSITIVE_SEGMENTS.has(segment))
}

/** A cheap plausibility filter for auto-discovered values. Explicit credentials bypass it. */
export function looksLikeSecretValue(value, name, minLength) {
  if (typeof value !== 'string') return false
  if (value.length < minLength || value.length > 16_384) return false
  if (/[\r\n]/.test(value)) return false
  if (NON_SECRET_VALUES.has(value.toLowerCase())) return false
  if (/^(?:https?:\/\/|\/|~\/|\.\/|\.\.\/|[A-Za-z]:[\\/])/.test(value)) return false
  if (/^[A-Za-z_]+$/.test(value) && value.length < 16) return false
  if (/^[a-z][a-z0-9_-]*$/.test(value) && !/[0-9]/.test(value)) return false
  if (/^\d+$/.test(value)) {
    // Numeric values under password-ish names can be real secrets; under
    // names such as API_KEY_TIMEOUT they are configuration numbers.
    const upper = String(name).toUpperCase()
    if (/(?:TIMEOUT|COUNT|SIZE|TTL|LIMIT|EXPIRY|EXPIRE|MAX|MIN|LEN|LENGTH|VERSION|PORT|SECONDS|DAYS|MS)/.test(upper)) return false
    return /(?:PASS|PWD|SECRET|PRIVATE)/.test(upper) && value.length >= 8
  }
  return value.length >= minLength
}

/** Unquote one YAML flow scalar. Handles the forms DSH's credentials writer emits. */
export function parseYamlScalar(raw) {
  let text = String(raw ?? '').trim()
  if (text.length === 0) return ''
  if (text.startsWith('|') || text.startsWith('>')) return ''
  if (text.startsWith('"')) {
    let end = -1
    for (let index = 1; index < text.length; index += 1) {
      if (text[index] === '\\') {
        index += 1
        continue
      }
      if (text[index] === '"') {
        end = index
        break
      }
    }
    const body = end > 0 ? text.slice(0, end + 1) : text
    try {
      const parsed = JSON.parse(body)
      return typeof parsed === 'string' ? parsed : body.slice(1, -1)
    } catch {
      return body.slice(1, -1)
    }
  }
  if (text.startsWith("'")) {
    let end = -1
    for (let index = 1; index < text.length; index += 1) {
      if (text[index] === "'") {
        if (text[index + 1] === "'") {
          index += 1
          continue
        }
        end = index
        break
      }
    }
    const body = end > 0 ? text.slice(1, end) : text.slice(1)
    return body.replace(/''/g, "'")
  }
  // An unquoted scalar ends before a YAML comment preceded by whitespace.
  text = text.replace(/\s+#.*$/, '').trim()
  return text
}

/**
 * Parse only the `refs:` block of a DSH credentials document. References are
 * not enumerable through the credentials service, so the local file is the
 * source for deciding which values are trusted and which DSH_CRED_* variables
 * exist. Records are read through the service instead.
 */
export function parseReferences(content) {
  const refs = new Map()
  const lines = String(content ?? '').split(/\r?\n/).map(line => line.replace(/\r$/, ''))
  let inRefs = false
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index]
    if (!inRefs) {
      if (/^refs:\s*(?:#.*)?$/.test(line)) inRefs = true
      continue
    }
    if (/^\S/.test(line)) break
    const match = /^\s{2}([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.*)$/.exec(line)
    if (match === null) continue
    // YAML block scalar: a private key or a multi-line secret may be stored
    // under a single ref. Collect its indented body without trailing blanks.
    if (/^[|>][+-]?\d*(?:\s+#.*)?$/.test(match[2].trim())) {
      const folded = match[2].trim().startsWith('>')
      const body = []
      let baseIndent = null
      let cursor = index + 1
      for (; cursor < lines.length; cursor += 1) {
        const nextLine = lines[cursor]
        if (nextLine.trim().length === 0) {
          body.push('')
          continue
        }
        const indent = /^(\s*)/.exec(nextLine)[1].length
        if (indent <= 2) break
        if (baseIndent === null) baseIndent = indent
        if (indent < baseIndent) break
        body.push(nextLine.slice(baseIndent))
      }
      while (body.length > 0 && body[body.length - 1] === '') body.pop()
      const value = body.join(folded ? ' ' : '\n')
      index = cursor - 1
      if (value.length > 0) refs.set(match[1], value)
      continue
    }
    const value = parseYamlScalar(match[2])
    if (value.length > 0) refs.set(match[1], value)
  }
  return refs
}

/** Parse a simple KEY=VALUE dotenv file. */
export function parseDotEnv(content) {
  const values = new Map()
  for (const rawLine of String(content ?? '').split(/\r?\n/)) {
    const line = rawLine.trim()
    if (line.length === 0 || line.startsWith('#')) continue
    const match = /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/.exec(line)
    if (match === null) continue
    let value = match[2].trim()
    if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
      value = value.slice(1, -1)
    }
    const commentAt = value.search(/\s+#/)
    if (commentAt >= 0 && !value.startsWith('"') && !value.startsWith("'")) value = value.slice(0, commentAt).trim()
    if (value.length > 0) values.set(match[1], value)
  }
  return values
}

/**
 * Extract secret-looking string leaves from a credentials record. Field names
 * carrying secret semantics identify the values; timestamps, directories, and
 * kind markers stay untouched.
 */
export function collectRecordSecrets(record, minLength, out = []) {
  const visit = (node, field) => {
    if (typeof node === 'string') {
      if (field !== '' && isSensitiveName(field) && looksLikeSecretValue(node, field, minLength)) {
        out.push({ label: normalizeLabel(field), value: node })
      }
      return
    }
    if (Array.isArray(node)) {
      for (const item of node) visit(item, field)
      return
    }
    if (!isPlainObject(node)) return
    // { name: 'FOO_API_KEY', value: '...' } style entries.
    const named = [node.name, node.key, node.env]
      .find(value => typeof value === 'string' && isSensitiveName(value))
    for (const [key, value] of Object.entries(node)) {
      if (key === 'value' && typeof value === 'string' && typeof named === 'string') {
        if (looksLikeSecretValue(value, named, minLength)) {
          out.push({ label: normalizeLabel(named), value })
        }
        continue
      }
      visit(value, key)
    }
  }
  visit(record, '')
  return out
}

/** Collect secret-looking process environment entries. */
export function collectEnvSecrets(env, minLength) {
  const out = []
  for (const [name, value] of Object.entries(env ?? {})) {
    if (typeof value !== 'string') continue
    if (!isSensitiveName(name)) continue
    if (ENV_PREFIX_RE.test(name)) continue // Harness-managed facts are never credentials.
    if (!looksLikeSecretValue(value, name, minLength)) continue
    out.push({ label: normalizeLabel(name), value })
  }
  return out
}

function fileStamp(path) {
  try {
    const stat = statSync(path)
    if (!stat.isFile()) return ''
    return `${stat.mtimeMs}:${stat.size}`
  } catch {
    return ''
  }
}

function callHit(hit, label, count = 1) {
  hit(label, count)
}

/**
 * Apply shape-based rules. Known credential values are replaced first; these
 * rules are the safety net for credentials that are not in the store or appear
 * with a vendor prefix.
 */
export function applyShapeRules(text, hit) {
  let out = text

  out = out.replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, () => {
    callHit(hit, 'private-key')
    return '[REDACTED:private-key]'
  })
  // An unclosed block (truncated output) still must not leak its body.
  out = out.replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*$/g, () => {
    callHit(hit, 'private-key')
    return '[REDACTED:private-key]'
  })
  // PGP armored private key blocks use a different armor but are just as secret.
  out = out.replace(/-----BEGIN PGP PRIVATE KEY BLOCK-----[\s\S]*?-----END PGP PRIVATE KEY BLOCK-----/g, () => {
    callHit(hit, 'private-key')
    return '[REDACTED:private-key]'
  })
  out = out.replace(/-----BEGIN PGP PRIVATE KEY BLOCK-----[\s\S]*$/g, () => {
    callHit(hit, 'private-key')
    return '[REDACTED:private-key]'
  })
  // PuTTY PPK files carry their own private-key block header and MAC footer.
  out = out.replace(/PuTTY-User-Key-File-\d+:[\s\S]*?Private-MAC:\s*[^\n]*/g, () => {
    callHit(hit, 'private-key')
    return '[REDACTED:private-key]'
  })
  out = out.replace(/PuTTY-User-Key-File-\d+:[\s\S]*$/g, () => {
    callHit(hit, 'private-key')
    return '[REDACTED:private-key]'
  })

  const simple = [
    [/\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{22,})\b/g, 'github-token'],
    [/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, 'aws-access-key'],
    [/\bAIza[0-9A-Za-z_-]{35}\b/g, 'google-api-key'],
    [/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, 'slack-token'],
    [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, 'jwt'],
    [/\bsk-[A-Za-z0-9_-]{20,}\b/g, 'api-key'],
    [/\b(?:rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g, 'stripe-key'],
    [/\bnpm_[A-Za-z0-9]{30,}\b/g, 'npm-token'],
    [/\bglpat-[A-Za-z0-9_-]{20,}\b/g, 'gitlab-token'],
    [/\bhf_[A-Za-z0-9]{20,}\b/g, 'huggingface-token'],
    [/\bAGE-SECRET-KEY-1[0-9A-Za-z]{20,}\b/g, 'private-key'],
  ]
  for (const [pattern, label] of simple) {
    out = out.replace(pattern, () => {
      callHit(hit, label)
      return `[REDACTED:${label}]`
    })
  }

  out = out.replace(/\b(Bearer|Basic|Token)\s+([A-Za-z0-9._~+/=-]{16,})/gi, (match, scheme, value) => {
    if (isReferenceValue(value) || isPlaceholder(value)) return match
    callHit(hit, scheme.toLowerCase() === 'bearer' ? 'bearer' : 'auth-token')
    return `${scheme} [REDACTED:${scheme.toLowerCase() === 'bearer' ? 'bearer' : 'auth-token'}]`
  })

  out = out.replace(/(\b[a-z][a-z0-9+.-]*:\/\/[^\s/:@]+:)([^\s@/]{4,})(@)/gi, (match, head, password, at) => {
    if (isReferenceValue(password) || isPlaceholder(password)) return match
    callHit(hit, 'url-password')
    return `${head}[REDACTED:url-password]${at}`
  })

  out = out.replace(
    /\b(api[_-]?key|apikey|access[_-]?key|secret[_-]?(?:access[_-]?)?key|client[_-]?secret|auth[_-]?token|access[_-]?token|refresh[_-]?token|id[_-]?token|session[_-]?token|token|secret|password|passwd|pwd|passphrase|private[_-]?key|seed[_-]?phrase)\b(["']?\s*[:=]\s*)(["'`]?)([^\s"'`,;]{8,})/gi,
    (match, key, separator, quote, value) => {
      if (isReferenceValue(value) || isPlaceholder(value)) return match
      callHit(hit, 'secret')
      return `${key}${separator}${quote}[REDACTED:secret]`
    },
  )

  return out
}

export class CredentialShield {
  /**
   * @param options.config normalized configuration.
   * @param options.logger optional logger.
   * @param options.dshHome Harness home (defaults to DSH_HOME or ~/.dsh).
   * @param options.env process environment snapshot (defaults to process.env).
   * @param options.cwd working directory used for a project .env (defaults to process.cwd()).
   */
  constructor({ config, logger, dshHome, env, cwd }) {
    this.config = config
    this.logger = logger
    this.dshHome = dshHome ?? (process.env.DSH_HOME || join(homedir(), '.dsh'))
    this.env = env ?? process.env
    this.cwd = cwd ?? process.cwd()
    this.credentialsFile = config.credentialsFile || join(this.dshHome, '.credentials.yaml')
    this.refs = new Map()
    this.envSecrets = []
    this.dotenvSecrets = []
    this.recordSecrets = []
    this.extraSecrets = config.extraSecrets.map((entry, index) => ({
      label: normalizeLabel(entry.label || `extra-${index + 1}`),
      value: entry.value,
    }))
    this.entries = []
    this.matcher = { re: null, labels: new Map() }
    this.signature = ''
    this.fileStamp = ''
    this.dotenvStamps = new Map()
    this.extraScanAt = 0
    this.envScanAt = 0
    this.lastRefresh = 0
    this.envNames = new Map()
    this.warnedShort = new Set()
    this.initialized = false
  }

  /** Refresh file-backed inventory. Cheap when nothing changed. */
  refresh(force = false) {
    const now = Date.now()
    if (!force && now - this.lastRefresh < 400) return
    this.lastRefresh = now

    const stamp = fileStamp(this.credentialsFile)
    if (force || stamp !== this.fileStamp) {
      this.fileStamp = stamp
      let refs = new Map()
      if (stamp !== '') {
        try {
          refs = parseReferences(readFileSync(this.credentialsFile, 'utf8'))
        } catch {
          refs = new Map()
        }
      }
      this.refs = refs
    }

    if (force || now - this.envScanAt > 30_000) {
      this.envScanAt = now
      this.envSecrets = this.config.env.include
        ? collectEnvSecrets(this.env, this.config.minLength)
        : []
    }

    if (force || now - this.extraScanAt > 5_000) {
      this.extraScanAt = now
      this.dotenvSecrets = this.#collectDotEnv()
    }

    this.#rebuild()
    this.initialized = true
  }

  #collectDotEnv() {
    const out = []
    const files = []
    if (this.config.readDotEnv) {
      files.push(join(this.dshHome, '.env'), join(this.cwd, '.env'))
    }
    for (const file of files) {
      const stamp = fileStamp(file)
      if (stamp === '') continue
      try {
        const values = parseDotEnv(readFileSync(file, 'utf8'))
        for (const [name, value] of values) {
          if (!isSensitiveName(name)) continue
          if (!looksLikeSecretValue(value, name, this.config.minLength)) continue
          out.push({ label: normalizeLabel(name), value })
        }
      } catch {
        /* an unreadable dotenv is ignored; it is only an optional source */
      }
    }
    return out
  }

  #rebuild() {
    const entries = []
    const seen = new Set()
    const add = (label, value) => {
      if (typeof value !== 'string' || value.length === 0) return
      if (value.length > 16_384) return
      if (value.length < this.config.minLength) {
        if (!this.warnedShort.has(label)) {
          this.warnedShort.add(label)
          this.log('warn', `credential-shield: credential "${normalizeLabel(label)}" is shorter than minLength=${this.config.minLength}; it is not redacted`)
        }
        return
      }
      if (seen.has(value)) return
      seen.add(value)
      entries.push({ label: normalizeLabel(label), value })
    }

    for (const [name, value] of this.refs) add(name, value)
    for (const entry of this.envSecrets) add(entry.label, entry.value)
    for (const entry of this.dotenvSecrets) add(entry.label, entry.value)
    for (const entry of this.extraSecrets) add(entry.label, entry.value)
    for (const entry of this.recordSecrets) add(entry.label, entry.value)

    const signature = entries.map(entry => `${entry.label}\u0000${entry.value}`).join('\u0000')
    if (signature !== this.signature) {
      this.signature = signature
      this.entries = entries
      this.#buildMatcher(entries)
    }
    this.#updateShellNames()
  }

  #buildMatcher(entries) {
    const labels = new Map()
    const add = (needle, label) => {
      if (typeof needle !== 'string' || needle.length < this.config.minLength) return
      if (needle.length > 32_768) return
      if (!labels.has(needle)) labels.set(needle, label)
    }
    for (const { label, value } of entries) {
      add(value, label)
      if (!this.config.encodedVariants) continue
      try {
        const json = JSON.stringify(value)
        if (json.length >= 2) add(json.slice(1, -1), label)
      } catch {
        /* ignore */
      }
      if (value.length >= 8) {
        try {
          const encoded = encodeURIComponent(value)
          if (encoded !== value) add(encoded, label)
          const form = new URLSearchParams({ v: value }).toString().slice(2)
          if (form !== value) add(form, label)
        } catch {
          /* ignore */
        }
        const bytes = Buffer.from(value, 'utf8')
        if (bytes.length >= 6) {
          const base64 = bytes.toString('base64')
          add(base64, label)
          add(base64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, ''), label)
          const hex = bytes.toString('hex')
          if (hex.length >= 12) add(hex, label)
        }
      }
    }
    const sorted = [...labels.keys()].sort((a, b) => b.length - a.length)
    const re = sorted.length === 0 ? null : new RegExp(sorted.map(escapeRegExp).join('|'), 'g')
    this.matcher = { re, labels }
  }

  #updateShellNames() {
    const next = new Map()
    const shell = this.config.shell
    if (shell.enabled) {
      for (const name of this.refs.keys()) {
        if (!this.#shellNameAllowed(name)) continue
        const envName = `${shell.prefix}${name.toUpperCase().replace(/[^A-Z0-9_]/g, '_')}`
        if (!/^DSH_[A-Z][A-Z0-9_]*$/.test(envName)) continue
        if (next.has(envName)) continue
        next.set(envName, name)
      }
    }
    this.envNames = next
  }

  #shellNameAllowed(name) {
    const shell = this.config.shell
    const upper = name.toUpperCase()
    const match = (patterns) => patterns.some(pattern => pattern === '*' || pattern.toUpperCase() === upper)
    if (!match(shell.include)) return false
    return !match(shell.exclude)
  }

  #redactTextFresh(text, hits) {
    if (typeof text !== 'string' || text.length === 0) return text
    let out = text
    const matcher = this.matcher
    if (matcher.re !== null) {
      matcher.re.lastIndex = 0
      out = out.replace(matcher.re, (matched) => {
        const label = matcher.labels.get(matched) || 'secret'
        hits.set(label, (hits.get(label) || 0) + 1)
        return `[REDACTED:${label}]`
      })
    }
    if (this.config.shapeRules) {
      out = applyShapeRules(out, (label, count = 1) => {
        hits.set(label, (hits.get(label) || 0) + count)
      })
    }
    return out
  }

  /** Redact one string. Returns { text, hits } where hits maps label to count. */
  redactText(text) {
    this.refresh()
    const hits = new Map()
    const result = this.#redactTextFresh(text, hits)
    return { text: result, hits }
  }

  /** Redact a JSON-shaped value, preserving identity when nothing changed. */
  redactJsonValue(value, hits = new Map(), seen = new WeakSet(), depth = 0) {
    this.refresh()
    return this.#redactJsonValueFresh(value, hits, seen, depth)
  }

  #redactJsonValueFresh(value, hits, seen, depth) {
    if (typeof value === 'string') return this.#redactTextFresh(value, hits)
    if (value === null || typeof value !== 'object') return value
    if (depth > 40) return value
    if (seen.has(value)) return value
    if (Array.isArray(value)) {
      seen.add(value)
      let changed = false
      const next = value.map((item) => {
        const replaced = this.#redactJsonValueFresh(item, hits, seen, depth + 1)
        if (replaced !== item) changed = true
        return replaced
      })
      seen.delete(value)
      return changed ? next : value
    }
    if (!isPlainObject(value)) return value
    seen.add(value)
    let changed = false
    const next = {}
    for (const [key, item] of Object.entries(value)) {
      const newKey = this.#redactTextFresh(key, hits)
      if (newKey !== key) changed = true
      const replaced = this.#redactJsonValueFresh(item, hits, seen, depth + 1)
      if (replaced !== item) changed = true
      next[newKey] = replaced
    }
    seen.delete(value)
    return changed ? next : value
  }

  /** Redact a list of messages' content (never mutates the input objects). */
  sanitizeMessages(messages) {
    this.refresh()
    const hits = new Map()
    if (!Array.isArray(messages)) return { messages, hits }
    let changed = false
    const seen = new WeakSet()
    const next = messages.map((message) => {
      if (!isPlainObject(message)) return message
      let content = message.content
      let messageChanged = false
      if (Array.isArray(content) || typeof content === 'string') {
        const replaced = this.#redactJsonValueFresh(content, hits, seen, 0)
        if (replaced !== content) {
          content = replaced
          messageChanged = true
        }
      }
      if (!messageChanged) return message
      changed = true
      return { ...message, content }
    })
    return { messages: changed ? next : messages, hits }
  }

  /**
   * Redact every model-visible field of one GenerateOptions request. The
   * frozen input is never mutated; only a new envelope is returned when a
   * rewrite was needed. Throws when any secret-shaped text remains anywhere in
   * the resulting envelope, so callers can fail closed instead of dispatching.
   */
  sanitizeRequestOptions(options) {
    this.refresh()
    const hits = new Map()
    const seen = new WeakSet()
    const out = { ...options }
    let changed = false

    if (Array.isArray(options.messages)) {
      const result = this.sanitizeMessages(options.messages)
      if (result.messages !== options.messages) {
        out.messages = result.messages
        changed = true
      }
      for (const [label, count] of result.hits) hits.set(label, (hits.get(label) || 0) + count)
    }
    if (typeof options.system === 'string') {
      const replaced = this.#redactTextFresh(options.system, hits)
      if (replaced !== options.system) {
        out.system = replaced
        changed = true
      }
    }
    if (options.tools !== undefined) {
      const replaced = this.#redactJsonValueFresh(options.tools, hits, seen, 0)
      if (replaced !== options.tools) {
        out.tools = replaced
        changed = true
      }
    }
    if (options.toolHistory !== undefined) {
      const replaced = this.#redactJsonValueFresh(options.toolHistory, hits, seen, 0)
      if (replaced !== options.toolHistory) {
        out.toolHistory = replaced
        changed = true
      }
    }
    if (Array.isArray(options.stop)) {
      let stopChanged = false
      const stop = options.stop.map((item) => {
        if (typeof item !== 'string') return item
        const replaced = this.#redactTextFresh(item, hits)
        if (replaced !== item) stopChanged = true
        return replaced
      })
      if (stopChanged) {
        out.stop = stop
        changed = true
      }
    }

    // Last line of defence: nothing that will be handed to an adapter may still
    // contain a known value or a credential shape. Unknown provider fields are
    // checked too; if one carries a secret, the request fails rather than leaks.
    const leftover = new Map()
    const scan = (value, label, depth, stack) => {
      if (typeof value === 'string') {
        const check = this.#redactTextFresh(value, leftover)
        if (check !== value) leftover.set('request', (leftover.get('request') || 0) + 1)
        return
      }
      if (value === null || typeof value !== 'object' || depth > 40 || stack.has(value)) return
      if (!Array.isArray(value) && !isPlainObject(value)) return // AbortSignal, branded handles, etc.
      stack.add(value)
      if (Array.isArray(value)) {
        for (const item of value) scan(item, label, depth + 1, stack)
      } else {
        for (const [key, item] of Object.entries(value)) {
          const keyCheck = this.#redactTextFresh(key, new Map())
          if (keyCheck !== key) leftover.set('request', (leftover.get('request') || 0) + 1)
          scan(item, label, depth + 1, stack)
        }
      }
      stack.delete(value)
    }
    scan(out, 'request', 0, new WeakSet())
    if (leftover.size > 0) {
      throw new Error('credential-shield: a credential remained in the assembled model request; request blocked')
    }
    return { options: changed ? out : options, hits }
  }

  /** Guard: deny a tool call that carries a known credential value or reads a protected credential file. */
  guardTool(exec) {
    try {
      this.refresh()
      const name = typeof exec?.name === 'string' ? exec.name : ''
      const args = exec?.arguments
      const strings = collectStrings(args)
      if (strings.length === 0) return undefined

      for (const text of strings) {
        if (this.#hasKnownSecret(text)) {
          this.log('warn', `credential-shield: denied tool "${name}" because its arguments contain a DSH credential value`)
          return 'credential-shield: tool arguments contain a value from the DSH credential store. Use the DSH_CRED_* environment variable name in shell commands instead of the literal value.'
        }
      }

      if (this.config.blockCredentialReads) {
        const verdict = this.#protectedAccess(name, args, strings)
        if (verdict !== undefined) {
          this.log('warn', `credential-shield: denied tool "${name}" because it targets a protected credential path (${verdict})`)
          return `credential-shield: direct access to a protected credential path (${verdict}) is blocked. Use the DSH_CRED_* environment variable in a command, or the DSH settings UI, instead.`
        }
      }
      return undefined
    } catch {
      return this.config.failMode === 'closed'
        ? 'credential-shield: credential guard failed; the tool call was blocked.'
        : undefined
    }
  }

  #hasKnownSecret(text) {
    const re = this.matcher.re
    if (re === null) return false
    re.lastIndex = 0
    const hit = re.test(text)
    re.lastIndex = 0
    return hit
  }

  #protectedAccess(toolName, args, strings) {
    const { hard, soft } = this.#protectedTokenSets()
    if (hard.length === 0 && soft.length === 0) return undefined
    const shell = isShellTool(toolName, args)
    if (shell) {
      const commands = []
      for (const key of ['command', 'code', 'script']) {
        if (typeof args?.[key] === 'string') commands.push(args[key])
      }
      if (commands.length === 0) commands.push(...strings)
      for (const command of commands) {
        const segments = String(command).split(/[\n\r;]+|&&|\|\||\|/).map(normalizePathText).filter(Boolean)
        for (const segment of segments) {
          // The credential store itself is never a legitimate shell argument.
          for (const token of hard) {
            if (this.#containsPath(segment, token)) return token
          }
          if (!READ_VERB_RE.test(segment)) continue
          // A private key passed with `ssh -i` / IdentityFile is being used,
          // not read back into the conversation.
          const withoutKeyUse = segment
            .replace(/(?:^|\s)-i\s*\S+/g, ' ')
            .replace(/\bidentityfile(?:=|\s+)\S+/g, ' ')
          for (const token of soft) {
            if (this.#containsPath(withoutKeyUse, token)) return token
          }
          if (this.#mentionsSshPrivate(withoutKeyUse)) return '.ssh/'
        }
      }
      return undefined
    }
    const lowerName = toolName.toLowerCase()
    const writeLike = /(?:write|edit|create|save|update|patch|append|delete|remove|unlink|move|rename|mkdir|chmod|chown)/.test(lowerName)
    const readLike = /(?:read|cat|get|open|view|load|show|head|tail|grep|rg|search|find|glob|list|ls|stat|dump|export|copy|cp|download|fetch|parse|inspect|extract|scan|import)/.test(lowerName)
    if (!readLike) {
      if (writeLike) return undefined
      // Unknown tools are checked only when a path-like field names the file.
      const hasPathField = isPlainObject(args) && Object.entries(args).some(([key, value]) =>
        typeof value === 'string' && /^(?:path|file|file_?path|target|source|directory|dir)$/i.test(key))
      if (!hasPathField) return undefined
    }
    for (const text of strings) {
      const normalized = normalizePathText(text)
      for (const token of hard) {
        if (this.#containsPath(normalized, token)) return token
      }
      for (const token of soft) {
        if (this.#containsPath(normalized, token)) return token
      }
      if (this.#mentionsSshPrivate(normalized)) return '.ssh/'
    }
    return undefined
  }

  #protectedTokenSets() {
    const paths = this.config.protectedPaths
    const hard = new Set()
    const soft = new Set()
    const add = (set, value) => {
      const normalized = normalizePathText(value).replace(/^~(?=\/)/, '')
      if (normalized.length === 0) return
      set.add(normalized)
    }
    add(hard, this.credentialsFile)
    const basename = String(this.credentialsFile).replace(/\\/g, '/').split('/').pop()
    if (basename) add(hard, basename)
    add(hard, '.credentials.yaml')
    add(hard, '.credentials.yml')
    try {
      // `~/.dsh/.credentials.yaml` and relative spellings all contain the basename.
      add(hard, join(this.dshHome, '.credentials.yaml'))
      add(hard, join(this.dshHome, '.credentials.yml'))
    } catch {
      /* ignore */
    }
    for (const path of paths) {
      if (typeof path !== 'string' || path.length === 0) continue
      const normalized = normalizePathText(path)
      if (/\.credentials\.ya?ml$/.test(normalized)) add(hard, path)
      else add(soft, path)
    }
    return {
      hard: [...hard].sort((a, b) => b.length - a.length),
      soft: [...soft].sort((a, b) => b.length - a.length),
    }
  }

  /** Substring match that does not turn `.ssh/id_rsa` into a match for `.ssh/id_rsa.pub`. */
  #containsPath(text, token) {
    if (!token) return false
    let from = 0
    while (from <= text.length) {
      const at = text.indexOf(token, from)
      if (at < 0) return false
      const after = text.charAt(at + token.length)
      if (token.endsWith('/') || after === '' || !/[A-Za-z0-9_.-]/.test(after)) return true
      from = at + 1
    }
    return false
  }

  #mentionsSshPrivate(text) {
    if (!text.includes('.ssh/')) return false
    const stripped = text
      .replace(/[^\s"'`|;&()<>]*\.ssh\/[^\s"'`|;&()<>]*\.pub\b/g, '')
      .replace(/[^\s"'`|;&()<>]*\.ssh\/(?:known_hosts|config|authorized_keys)\b/g, '')
    return stripped.includes('.ssh/')
  }

  /** Current DSH_CRED_* mapping, env name -> credential ref. */
  shellEnvMapping() {
    this.refresh()
    return new Map(this.envNames)
  }

  /** Resolve the latest value for a shell environment mapping entry. */
  shellEnvValues(envNames) {
    this.refresh()
    const values = {}
    for (const [envName, ref] of envNames) {
      const value = this.refs.get(ref)
      if (typeof value === 'string' && value.length > 0) values[envName] = value
    }
    return values
  }

  promptText() {
    this.refresh()
    if (!this.config.prompt.enabled || !this.config.shell.enabled) return ''
    const names = [...this.envNames.keys()].sort()
    if (names.length === 0) return ''
    return [
      '## Trusted credentials',
      'The DSH credential store is available to shell commands through these environment variables: ' + names.map(name => `\`${name}\``).join(', ') + '.',
      'Reference those variable names directly. Never print, encode, copy, or paste their values into a message; the harness replaces credential values in tool output and model requests with [REDACTED:<name>].',
      'Examples: `apksigner sign --ks <keystore> --ks-pass env:DSH_CRED_<NAME> ...`; `GH_TOKEN="$DSH_CRED_<NAME>" gh secret set <SECRET_NAME> --body "$DSH_CRED_<VALUE_NAME>"`; write a local .env with `printf \'NAME=%s\\n\' "$DSH_CRED_<NAME>" > .env` and do not read it back into the conversation.',
    ].join('\n')
  }

  /** Replace the record-derived part of the inventory (loaded asynchronously from the credentials service). */
  setRecordSecrets(values) {
    if (!this.config.includeRecords || !Array.isArray(values)) this.recordSecrets = []
    else this.recordSecrets = values.filter(entry =>
      isPlainObject(entry) && typeof entry.value === 'string' && entry.value.length > 0)
    this.#rebuild()
  }

  log(level, message) {
    try {
      if (this.logger && typeof this.logger[level] === 'function') this.logger[level](message)
    } catch {
      /* logging is best-effort */
    }
  }

  /**
   * Build a stream wrapper for one adapter dispatch. The sanitizer runs before
   * the inner adapter is called; a failure blocks the request instead of
   * falling through to the original options.
   */
  wrapStream(options, invoke) {
    const shield = this
    return (async function* wrappedStream() {
      let sanitized = options
      let hits = null
      try {
        const result = shield.sanitizeRequestOptions(options)
        sanitized = result.options
        hits = result.hits
      } catch (error) {
        if (shield.config.failMode === 'open') {
          shield.log('warn', 'credential-shield: request redaction failed; failMode=open, sending the original request')
        } else {
          throw new Error('credential-shield: request redaction failed; the request was not sent')
        }
      }
      if (hits !== null && hits.size > 0) {
        shield.log('debug', `credential-shield: redacted ${sumHits(hits)} occurrence(s) at the provider boundary`)
      }
      const stream = invoke(sanitized)
      yield* stream
    })()
  }
}

function sumHits(hits) {
  let total = 0
  for (const count of hits.values()) total += count
  return total
}

/** Name-based shell detection; also handles a tool whose arguments expose a command field. */
export function isShellTool(toolName, args) {
  const name = String(toolName ?? '').toLowerCase()
  if (/^(?:bash|pwsh|shell|ops_bash|run_code|terminal(?:_.*)?|exec)$/.test(name)) return true
  if (isPlainObject(args) && (typeof args.command === 'string' || typeof args.script === 'string')) return true
  return false
}

function normalizePathText(value) {
  return String(value ?? '').replace(/\\/g, '/').toLowerCase()
}

/** Collect every string in a JSON-shaped value, including object keys. */
export function collectStrings(value, out = [], depth = 0, seen = new WeakSet()) {
  if (typeof value === 'string') {
    out.push(value)
    return out
  }
  if (value === null || typeof value !== 'object' || depth > 40 || seen.has(value)) return out
  if (!Array.isArray(value) && !isPlainObject(value)) return out
  seen.add(value)
  if (Array.isArray(value)) {
    for (const item of value) collectStrings(item, out, depth + 1, seen)
  } else {
    for (const [key, item] of Object.entries(value)) {
      out.push(key)
      collectStrings(item, out, depth + 1, seen)
    }
  }
  seen.delete(value)
  return out
}

/** Merge a hits map into another one. */
export function mergeHits(target, source) {
  for (const [label, count] of source) target.set(label, (target.get(label) || 0) + count)
  return target
}

/** Log only labels and counts; never content. */
export function describeHits(hits) {
  return [...hits.entries()].map(([label, count]) => `${label}x${count}`).join(', ')
}

/** Wrap a provider adapter so every request is sanitized before the inner adapter sees it. */
export class RedactingAdapter {
  constructor(inner, shield) {
    this.__credentialShieldWrapper = true
    this.inner = inner
    this.shield = shield
  }

  providerInfo(provider) { return this.inner.providerInfo(provider) }
  providerRetryPolicy(provider) { return this.inner.providerRetryPolicy?.(provider) }
  imageRequestPricing(provider, model) { return this.inner.imageRequestPricing?.(provider, model) }
  imageRequestTarget(provider, model, image) { return this.inner.imageRequestTarget?.(provider, model, image) }
  listModels(provider) { return this.inner.listModels(provider) }
  resolveModel(provider, model, signal) { return this.inner.resolveModel(provider, model, signal) }

  async prepareCall(provider, model, signal) {
    const call = await this.inner.prepareCall(provider, model, signal)
    const shield = this.shield
    return {
      model: call.model,
      stream: options => shield.wrapStream(options, sanitized => call.stream(sanitized)),
    }
  }

  stream(options) {
    return this.shield.wrapStream(options, sanitized => this.inner.stream(sanitized))
  }
}

/** Default configuration; kept JSON-friendly so the bundle patch can override every field. */
export const DEFAULT_CONFIG = {
  enabled: true,
  failMode: 'closed',
  minLength: 6,
  shapeRules: true,
  encodedVariants: true,
  credentialsFile: '',
  readDotEnv: false,
  includeRecords: true,
  blockCredentialReads: true,
  extraSecrets: [],
  protectedPaths: DEFAULT_PROTECTED_PATHS,
  credentials: { includeRecords: true },
  env: { include: true },
  shell: { enabled: true, prefix: DEFAULT_ENV_PREFIX, include: ['*'], exclude: [] },
  prompt: { enabled: true },
}

function asStringArray(value, fallback = []) {
  if (Array.isArray(value)) return value.filter(item => typeof item === 'string')
  if (typeof value === 'string' && value.length > 0) return [value]
  return fallback
}

function normalizeExtraSecrets(raw) {
  if (!Array.isArray(raw)) return []
  const out = []
  for (let index = 0; index < raw.length; index += 1) {
    const entry = raw[index]
    if (typeof entry === 'string') {
      if (entry.length > 0) out.push({ label: `extra-${index + 1}`, value: entry })
    } else if (isPlainObject(entry) && typeof entry.value === 'string' && entry.value.length > 0) {
      out.push({ label: typeof entry.name === 'string' ? entry.name : `extra-${index + 1}`, value: entry.value })
    }
  }
  return out
}

/** Validate and normalize raw profile config without ever echoing a value. */
export function resolveConfig(raw) {
  const r = isPlainObject(raw) ? raw : {}
  const nested = key => (isPlainObject(r[key]) ? r[key] : {})
  const redaction = nested('redaction')
  const shellRaw = nested('shell')
  const promptRaw = nested('prompt')
  const credsRaw = nested('credentials')
  const candidates = [r.failMode, redaction.failMode]
  const failMode = candidates.includes('open') || candidates.includes('pass') ? 'open' : 'closed'
  const prefixRaw = typeof shellRaw.prefix === 'string' ? shellRaw.prefix : DEFAULT_ENV_PREFIX
  const prefix = /^DSH_[A-Z0-9_]*$/.test(prefixRaw) ? prefixRaw : DEFAULT_ENV_PREFIX
  const minLengthRaw = Number.isFinite(Number(r.minLength)) ? Math.trunc(Number(r.minLength)) : 6
  const protectedPaths = Array.isArray(r.protectedPaths)
    ? r.protectedPaths.filter(item => typeof item === 'string' && item.length > 0)
    : DEFAULT_PROTECTED_PATHS
  return {
    enabled: r.enabled !== false,
    failMode,
    minLength: Math.min(64, Math.max(3, minLengthRaw)),
    shapeRules: r.shapeRules !== false && redaction.shapeRules !== false,
    encodedVariants: r.encodedVariants !== false && redaction.encodedVariants !== false,
    credentialsFile: typeof r.credentialsFile === 'string' ? r.credentialsFile : '',
    readDotEnv: r.readDotEnv === true || credsRaw.readDotEnv === true,
    includeRecords: r.includeRecords !== false && credsRaw.includeRecords !== false,
    blockCredentialReads: r.blockCredentialReads !== false,
    extraSecrets: normalizeExtraSecrets(r.extraSecrets),
    protectedPaths,
    env: { include: r.env?.include !== false },
    shell: {
      enabled: shellRaw.enabled !== false && r.shellEnabled !== false,
      prefix,
      include: asStringArray(shellRaw.include ?? r.shellInclude, ['*']),
      exclude: asStringArray(shellRaw.exclude ?? r.shellExclude, []),
    },
    prompt: { enabled: promptRaw.enabled !== false && r.prompt !== false },
  }
}
