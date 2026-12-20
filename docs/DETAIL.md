# Credential shield

Keeps real values from the DSH credential store out of model context while still letting command-line tools use them.

## How it works

1. **Provider boundary**: the plugin wraps every model adapter and scrubs `messages`, `system`, `tools`, `toolHistory`, and `stop` before the request reaches the adapter. This covers the main conversation, session titles, compaction, subagents, and memory consolidation.
2. **Session ingress**: `agent/pre-step`, `tools/post-execute`, `tools/ptc-dispatch-log`, and `system-prompt/assemble` are scrubbed as well, so newly written session-log copies are clean.
3. **Inventory**: `refs` values from `.credentials.yaml`, secret/token fields of credential records, secret-looking environment variables, optional `.env` files, and `extraSecrets`. Matching is literal and does not require an `sk-` prefix: keystore passwords and arbitrary custom tokens are covered when their value reaches `minLength`.
4. **Usability**: `refs` are injected into shell tool subprocesses as `DSH_CRED_<REF>` environment variables. The model writes only the variable name. For example `apksigner --ks-pass env:DSH_CRED_KEYSTORE_PASS` or `GH_TOKEN="$DSH_CRED_GH_TOKEN" gh secret set NAME --body "$DSH_CRED_VALUE"`.
5. **Guard**: tool arguments carrying a known credential value are denied. A `.credentials.yaml` path in a shell argument is denied outright; other protected paths (`.ssh/`, `.aws/credentials`, `.npmrc`, etc.) are denied when a read/copy/encoding command targets them. Using a private key with `ssh -i`, running `ssh-keygen`, and reading `.pub`, `known_hosts`, or `config` remain allowed.
6. **Private-key shapes**: PEM/OpenSSH, PGP, PuTTY PPK, and age secret keys are covered by shape rules.
7. **Fail closed**: with the default `failMode: closed`, a failed redaction or scan blocks the request or rejects the step.

Placeholders are one-way `[REDACTED:<label>]`; responses are never rehydrated.

## Usage

- Add credentials such as `KEYSTORE_PASS`, `GH_TOKEN`, or `SIGNING_KEY` to the DSH credential store (`refs`).
- Let the agent run commands that reference the variables; the system prompt lists the available variable names.
- Tool output that echoes a value is shown to the model as a placeholder.

## Limits

- Historical session logs are not rewritten; old plaintext is scrubbed from outgoing requests but remains on disk until cleaned separately.
- Images and screenshots are not OCR'd.
- Random strings that are neither in the inventory nor match a known shape are not detected; add arbitrary-format secrets to `refs` or `extraSecrets`. Values shorter than `minLength` (default 6) are not redacted.
- A shell subprocess necessarily sees the real value to sign an APK or set a secret. The model sees only the variable name, but a command that deliberately transforms and prints the value may evade pattern redaction. For high-assurance work, restrict commands or remove the variable.
- Remote exec hosts do not receive `DSH_*` variables; the provider boundary and result redaction still apply.
- Adapter wrapping relies on the internal `LlmRuntime.adapters` registry and needs re-checking after a DSH major-version upgrade.
