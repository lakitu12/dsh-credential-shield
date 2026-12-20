/**
 * dsh-credential-shield — host-side Cordis plugin.
 *
 * Layered protection against DSH-managed credentials entering model context:
 *
 *  1. `agent/pre-step`, `tools/post-execute`, `tools/ptc-dispatch-log`, and
 *     `system-prompt/assemble` rewrite model-visible text before it is logged
 *     and sent (keeps the canonical session clean).
 *  2. Every provider adapter is wrapped: the final GenerateOptions envelope is
 *     scrubbed before the adapter sees it. This is the last line of defence
 *     and also covers resumed sessions, titles, compaction, and subagents.
 *  3. Credential refs are exposed to shell tools only as DSH_CRED_* environment
 *     variables, so commands such as apksigner and `gh secret set` can consume
 *     a secret while the model only ever writes the variable name.
 *  4. A monotonic tool guard refuses literal credential values in tool
 *     arguments and direct reads of credential files.
 */
import {
  CredentialShield,
  RedactingAdapter,
  collectRecordSecrets,
  describeHits,
  mergeHits,
  resolveConfig,
} from './lib/shield.js'

export const name = 'credential-shield'
export const inject = ['llm']

function hitsTotal(hits) {
  let total = 0
  for (const count of hits.values()) total += count
  return total
}

export function apply(ctx, rawConfig = {}) {
  const config = resolveConfig(rawConfig)
  if (!config.enabled) return

  const logger = ctx.logger
  let shield
  try {
    shield = new CredentialShield({ config, logger })
    shield.refresh(true)
  } catch {
    logger?.warn?.('credential-shield: failed to initialize the credential inventory')
    return
  }

  const logHits = (where, hits) => {
    if (hits === null || hits === undefined || hits.size === 0) return
    shield.log('debug', `credential-shield: redacted ${hitsTotal(hits)} occurrence(s) at ${where} (${describeHits(hits)})`)
  }

  // ── 1. Ingress hooks: keep model-visible session content clean ────────────
  ctx.on('agent/pre-step', async (_payload, next) => {
    const decision = await next()
    if (decision === null || decision === undefined || decision.kind !== 'enter') return decision
    try {
      const result = shield.sanitizeMessages(decision.messages)
      if (result.hits.size === 0) return decision
      logHits('agent/pre-step', result.hits)
      return { ...decision, messages: result.messages }
    } catch {
      shield.log('warn', 'credential-shield: pre-step redaction failed')
      return config.failMode === 'open' ? decision : { kind: 'reject' }
    }
  }, { prepend: true })

  // No prepend here: the spill policy is prepended (outermost), so registering
  // inside it lets the spill see the already-redacted content.
  ctx.on('tools/post-execute', async (_exec, result, next) => {
    const decision = await next()
    if (decision === null || decision === undefined || decision.kind !== 'accept') return decision
    try {
      const hits = new Map()
      let out = decision
      let changed = false
      if (Object.hasOwn(decision, 'value')) {
        const replaced = shield.redactJsonValue(decision.value, hits)
        if (replaced !== decision.value) {
          out = { ...out, value: replaced }
          changed = true
        }
      } else {
        const content = decision.content !== undefined ? decision.content : result?.content
        if (content !== undefined) {
          const replaced = shield.redactJsonValue(content, hits)
          if (replaced !== content) {
            out = { ...out, content: replaced }
            changed = true
          }
        }
      }
      if (Array.isArray(decision.additionalContexts)) {
        const replaced = shield.redactJsonValue(decision.additionalContexts, hits)
        if (replaced !== decision.additionalContexts) {
          out = { ...out, additionalContexts: replaced }
          changed = true
        }
      }
      if (changed) logHits('tools/post-execute', hits)
      return changed ? out : decision
    } catch {
      shield.log('warn', 'credential-shield: tool-result redaction failed')
      if (config.failMode === 'open') return decision
      return {
        kind: 'block',
        feedback: [{ type: 'text', text: 'credential-shield: tool result withheld because redaction failed.' }],
      }
    }
  })

  // No prepend here either: the PTC spill policy is prepended (outermost), so
  // this listener runs inside it and the logged copy never spills plaintext.
  ctx.on('tools/ptc-dispatch-log', async (_dispatch, next) => {
    let content
    try {
      content = await next()
    } catch (error) {
      if (config.failMode === 'open') throw error
      shield.log('warn', 'credential-shield: PTC log redaction failed')
      return [{ type: 'text', text: '[credential-shield] PTC log content withheld because redaction failed.' }]
    }
    try {
      const hits = new Map()
      const replaced = shield.redactJsonValue(content, hits)
      if (hits.size > 0) logHits('tools/ptc-dispatch-log', hits)
      return replaced
    } catch {
      shield.log('warn', 'credential-shield: PTC log redaction failed')
      if (config.failMode === 'open') return content
      return [{ type: 'text', text: '[credential-shield] PTC log content withheld because redaction failed.' }]
    }
  })

  ctx.on('system-prompt/assemble', async (_assembly, _context, next) => {
    const assembly = await next()
    try {
      const hits = new Map()
      let changed = false
      const sections = assembly.sections.map((section) => {
        if (typeof section.text !== 'string') return section
        const replaced = shield.redactText(section.text)
        if (replaced.hits.size === 0) return section
        mergeHits(hits, replaced.hits)
        changed = true
        return { ...section, text: replaced.text }
      })
      const contexts = assembly.contexts.map((context) => {
        if (typeof context.text !== 'string') return context
        const replaced = shield.redactText(context.text)
        if (replaced.hits.size === 0) return context
        mergeHits(hits, replaced.hits)
        changed = true
        return { ...context, text: replaced.text }
      })
      let variables = assembly.variables
      if (variables !== null && typeof variables === 'object') {
        let variablesChanged = false
        const nextVariables = {}
        for (const [key, value] of Object.entries(variables)) {
          if (typeof value !== 'string') {
            nextVariables[key] = value
            continue
          }
          const replaced = shield.redactText(value)
          if (replaced.hits.size > 0) {
            mergeHits(hits, replaced.hits)
            variablesChanged = true
            changed = true
            nextVariables[key] = replaced.text
          } else {
            nextVariables[key] = value
          }
        }
        if (variablesChanged) variables = nextVariables
      }
      if (!changed) return assembly
      logHits('system-prompt/assemble', hits)
      return { ...assembly, sections, contexts, variables }
    } catch {
      shield.log('warn', 'credential-shield: system prompt redaction failed')
      if (config.failMode === 'open') return assembly
      return {
        ...assembly,
        sections: [{
          name: 'credential-shield',
          order: 0,
          text: '[credential-shield] system prompt withheld because redaction failed.',
          interpolate: false,
        }],
        contexts: [],
        variables: {},
      }
    }
  }, { prepend: true })

  // ── 2. Provider adapter wrapping: scrubs what actually reaches each model ──
  const installed = new Map()
  let adapterWarningLogged = false

  function installAdapters() {
    const llm = ctx.get('llm')
    const registry = llm?.adapters
    if (!(registry instanceof Map)) {
      if (!adapterWarningLogged) {
        adapterWarningLogged = true
        shield.log('warn', 'credential-shield: the llm adapter registry is not accessible; provider-boundary redaction is inactive')
      }
      return
    }
    adapterWarningLogged = false
    for (const [provider, registration] of registry) {
      const current = installed.get(provider)
      if (current && (current.wrapper === registration?.adapter || registration?.adapter === current.original?.adapter)) {
        if (registration?.adapter === current.original?.adapter) installed.delete(provider)
        else continue
      }
      const inner = registration?.adapter
      if (!inner || typeof inner.stream !== 'function') continue
      if (inner.__credentialShieldWrapper === true) continue
      try {
        const wrapper = new RedactingAdapter(inner, shield)
        registry.set(provider, { ...registration, adapter: wrapper })
        installed.set(provider, { original: registration, wrapper })
      } catch {
        shield.log('warn', `credential-shield: could not wrap the adapter for provider "${provider}"`)
      }
    }
    for (const [provider, record] of installed) {
      const registration = registry.get(provider)
      if (!registration || registration.adapter !== record.wrapper) installed.delete(provider)
    }
  }

  function restoreAdapters() {
    const llm = ctx.get('llm')
    const registry = llm?.adapters
    if (!(registry instanceof Map)) return
    for (const [provider, record] of installed) {
      const registration = registry.get(provider)
      if (registration && registration.adapter === record.wrapper) {
        registry.set(provider, record.original)
      }
    }
    installed.clear()
  }

  installAdapters()
  ctx.on('llm/adapters-updated', () => {
    try { installAdapters() } catch { /* remain quiet; the next refresh retries */ }
  })
  const adapterTimer = setInterval(() => {
    try { installAdapters() } catch { /* ignored */ }
  }, 5000)
  adapterTimer.unref?.()

  shield.log('info', `credential-shield: active (${shield.entries.length} secret value(s), ${shield.envNames.size} shell env var(s))`)

  // ── 3. Shell environment references for legitimate credential use ─────────
  ctx.inject(['shellEnv'], (sub) => {
    let registrationDispose = null
    let signature = ''

    function cleanup() {
      if (registrationDispose !== null) {
        try { registrationDispose() } catch { /* already disposed */ }
        registrationDispose = null
      }
      signature = ''
    }

    function applyRegistration() {
      const mapping = shield.shellEnvMapping()
      const keys = [...mapping.keys()].sort()
      const nextSignature = keys.map(key => `${key}=${mapping.get(key)}`).join('\n')
      if (nextSignature === signature) return
      if (registrationDispose !== null) {
        try { registrationDispose() } catch { /* ignore */ }
        registrationDispose = null
      }
      signature = nextSignature
      if (keys.length === 0) return
      const variables = {}
      for (const key of keys) {
        variables[key] = { description: `DSH credential ${mapping.get(key)}; secret value, never print it.` }
      }
      try {
        registrationDispose = sub.shellEnv.register({
          name: 'credential-shield',
          variables,
          resolve: () => {
            const current = shield.shellEnvMapping()
            const values = {}
            for (const key of keys) {
              const ref = current.get(key)
              if (ref === undefined) continue
              const value = shield.refs.get(ref)
              if (typeof value === 'string' && value.length > 0) values[key] = value
            }
            return values
          },
        })
      } catch {
        shield.log('warn', 'credential-shield: could not register shell credential environment variables')
        signature = ''
      }
    }

    applyRegistration()
    const timer = setInterval(() => {
      try {
        shield.refresh()
        applyRegistration()
      } catch { /* ignore */ }
    }, 1500)
    timer.unref?.()
    const stop = () => {
      clearInterval(timer)
      cleanup()
    }
    ctx.effect(() => stop, 'credential-shield: shell env cleanup')
    try {
      if (typeof sub.effect === 'function') sub.effect(() => stop, 'credential-shield: shell env fiber cleanup')
    } catch { /* the main effect still cleans up */ }
  })

  // ── 4. Tell the model the variable names (never values) ───────────────────
  ctx.inject(['systemPrompt'], (sub) => {
    let dispose = null
    try {
      dispose = sub.systemPrompt.section({
        name: 'credential-shield',
        order: 1800,
        text: () => shield.promptText(),
        interpolate: false,
      })
    } catch {
      shield.log('warn', 'credential-shield: could not register the credential prompt section')
      return
    }
    const cleanup = () => {
      if (typeof dispose === 'function') {
        try { dispose() } catch { /* ignore */ }
        dispose = null
      }
    }
    ctx.effect(() => cleanup, 'credential-shield: prompt section cleanup')
    try {
      if (typeof sub.effect === 'function') sub.effect(() => cleanup, 'credential-shield: prompt section fiber cleanup')
    } catch { /* main effect still cleans up */ }
  })

  // ── 5. Monotonic tool guard ────────────────────────────────────────────────
  ctx.inject(['tools'], (sub) => {
    let dispose = null
    try {
      dispose = sub.tools.guard(exec => shield.guardTool(exec))
    } catch {
      shield.log('warn', 'credential-shield: could not install the tool guard')
      return
    }
    const cleanup = () => {
      if (typeof dispose === 'function') {
        try { dispose() } catch { /* ignore */ }
        dispose = null
      }
    }
    ctx.effect(() => cleanup, 'credential-shield: tool guard cleanup')
    try {
      if (typeof sub.effect === 'function') sub.effect(() => cleanup, 'credential-shield: tool guard fiber cleanup')
    } catch { /* main effect still cleans up */ }
  })

  // ── 6. Record-backed credentials (grant tokens, provider env values, ...) ──
  ctx.inject(['credentials'], (sub) => {
    if (!config.includeRecords) return
    let stopped = false
    const load = async () => {
      try {
        const entries = await sub.credentials.listRecords()
        const values = []
        for (const entry of Array.isArray(entries) ? entries : []) {
          const key = entry && typeof entry === 'object' && 'key' in entry ? entry.key : entry
          if (typeof key !== 'string' && typeof key !== 'number') continue
          let record
          try {
            record = await sub.credentials.readRecord(key)
          } catch {
            continue
          }
          if (record !== undefined) collectRecordSecrets(record, config.minLength, values)
        }
        if (!stopped) shield.setRecordSecrets(values)
      } catch {
        shield.log('warn', 'credential-shield: could not enumerate credential records')
      }
    }
    void load()
    const disposers = []
    try {
      disposers.push(sub.on('credentials/record-updated', () => { void load() }))
      disposers.push(sub.on('credentials/reference-updated', () => {
        try { shield.refresh(true) } catch { /* ignore */ }
      }))
    } catch { /* events are optional */ }
    const cleanup = () => {
      stopped = true
      for (const dispose of disposers.splice(0)) {
        try { dispose() } catch { /* ignore */ }
      }
      shield.setRecordSecrets([])
    }
    ctx.effect(() => cleanup, 'credential-shield: credentials cleanup')
    try {
      if (typeof sub.effect === 'function') sub.effect(() => cleanup, 'credential-shield: credentials fiber cleanup')
    } catch { /* main effect still cleans up */ }
  })

  ctx.effect(() => () => {
    clearInterval(adapterTimer)
    restoreAdapters()
  }, 'credential-shield: adapter cleanup')
}

export default apply
