# 凭据护栏

把 DSH 凭据库里的真实值挡在模型上下文之外，同时允许命令行工具正常消费这些凭据。

## 机制

1. **请求边界**：包装每个模型适配器，在请求发出前对 `messages`、`system`、`tools`、`toolHistory`、`stop` 做脱敏，覆盖主对话、标题、压缩、子代理和记忆整理。
2. **会话入口**：`agent/pre-step`、`tools/post-execute`、`tools/ptc-dispatch-log`、`system-prompt/assemble` 四个官方钩子同步脱敏，保证新写入会话日志的副本也干净。
3. **凭据词表**：`.credentials.yaml` 的 `refs`、`credentials` records 中的 secret/token 字段、敏感命名的环境变量、可选 `.env` 与 `extraSecrets`。按字面匹配，不要求 `sk-` 前缀；keystore 口令、自定义 token 等任意格式都覆盖（值长度需达到 `minLength`）。
4. **可用性**：`refs` 以 `DSH_CRED_<REF>` 环境变量注入 shell 工具子进程；模型只写变量名，不看到值。例如 `apksigner --ks-pass env:DSH_CRED_KEYSTORE_PASS` 或 `GH_TOKEN="$DSH_CRED_GH_TOKEN" gh secret set NAME --body "$DSH_CRED_VALUE"`。
5. **守卫**：工具参数中出现已知凭据值会被拒绝；`.credentials.yaml` 路径在 shell 参数中出现即拒绝；其它受保护路径（`.ssh/`、`.aws/credentials`、`.npmrc` 等）在读取/复制/编码类命令中出现时拒绝。`ssh -i` 使用私钥、`ssh-keygen`、读取 `.pub`/`known_hosts`/`config` 不受影响。
6. **私钥形状**：PEM/OpenSSH/PGP/PuTTY PPK/age 私钥块在形状兜底中覆盖。
7. **失败关闭**：默认 `failMode: closed`，脱敏/扫描失败时阻止请求或拒绝该步。

占位符为 `[REDACTED:<label>]`，单向不可逆。

## 用法

- 在 DSH 设置或 `~/.dsh/.credentials.yaml` 的 `refs` 中添加 `KEYSTORE_PASS`、`GH_TOKEN`、`SIGNING_KEY` 等条目。
- 在会话中让模型执行引用这些变量的命令；系统提示会列出可用变量名。
- 命令输出即使回显了值，模型看到的也是占位符。

## 限制

- 不重写历史会话日志；旧明文在出站请求中会被替换，但磁盘上的旧日志需要另行清理。
- 图片/截图不做 OCR。
- 不在词表内、又不符合已知形状的随机串无法识别；把任意格式的密钥加入 `refs` 或 `extraSecrets` 即可精确覆盖。`minLength` 默认 6，短口令需调低。
- shell 子进程必须拿到真值才能完成签名、设置 secret 等操作；模型只能看到变量名，但无法阻止一个故意对值做任意变换后输出的命令。高保证场景应限制可执行命令或移除对应变量。
- 远端 exec host 不接收 `DSH_*` 环境变量；请求边界与结果脱敏仍然生效。
- adapter 包装依赖 `LlmRuntime.adapters` 内部注册表，主版本升级后需复核。
