# dsh-credential-shield

DSH 插件：防止 DSH 凭据库中的真实值进入模型上下文，同时保留命令行工具使用凭据的能力。

## 要求

- Node.js >= 20
- DSH `>=0.3.0-rc.4`
- profile 挂载 `llm` 服务。`shellEnv`、`systemPrompt`、`tools`、`credentials` 存在时启用对应集成，不存在时自动跳过
- 没有运行时依赖，没有构建步骤

## 安装

```bash
# 从 GitHub 安装
dsh plugin --profile web add github:lakitu12/dsh-credential-shield

# 固定提交
dsh plugin --profile web add github:lakitu12/dsh-credential-shield#<commit>

# 本地目录（开发）
dsh plugin --profile web add /path/to/dsh-credential-shield
```

安装后重启正在运行的 `dsh web`，让 host 侧插件重新加载。

## 行为

- **模型请求边界**：包装每个 provider adapter，在请求交给适配器前替换 `messages`、`system`、`tools`、`toolHistory`、`stop` 中的凭据值和密钥形状。覆盖主对话、会话标题、压缩、子代理和记忆整理。
- **会话入口**：`agent/pre-step`、`tools/post-execute`、`tools/ptc-dispatch-log`、`system-prompt/assemble` 同步替换，写入会话日志的副本同样不含真实值。
- **凭据来源**：`$DSH_HOME/.credentials.yaml` 的 `refs` 值（含 URL、base64、hex、JSON 转义变体）、`credentials` 服务 records 中带 secret/token 语义的字段、敏感命名的环境变量、可选的 `.env` 文件，以及配置项 `extraSecrets`。`refs` 按字面匹配，不要求 `sk-` 前缀，也不要求厂商格式；多行 YAML 块值同样解析。
- **密钥形状**：`sk-`、`ghp_`、`AKIA`、JWT、Bearer、`KEY=value` 赋值等，以及 PEM/OpenSSH、PGP、PuTTY PPK、age 私钥块。
- **shell 引用**：DSH 凭据库的 `refs` 以 `DSH_CRED_<REF>`（大写）环境变量注入 bash/pwsh 子进程。模型只看到变量名，系统提示只公布可用变量名。
- **工具守卫**：工具参数中包含已知凭据值会被拒绝。`.credentials.yaml` 路径出现在 shell 参数中即拒绝；其他受保护路径（`.ssh/`、`.aws/credentials`、`.npmrc` 等）在读取、复制或编码类命令中会被拒绝。`ssh -i ~/.ssh/key` 使用私钥、`ssh-keygen`、读取 `.pub`/`known_hosts`/`config`/`authorized_keys` 不受影响。
- **失败关闭**：默认 `failMode: closed`。脱敏或扫描失败时阻止请求或拒绝该步骤，不把原文发出。
- **单向替换**：占位符为 `[REDACTED:<label>]`，插件不会把响应里的占位符还原为真值。

## 使用

`refs` 的键会被转换为 `DSH_CRED_<REF>` 环境变量。例如配置以下 `refs`：

```yaml
refs:
  KEYSTORE_PASS: <口令>
  GH_TOKEN: <GitHub token>
  SIGNING_KEY: <要写入仓库 secret 的值>
  DB_PASSWORD: <数据库口令>
```

模型可以这样执行命令，命令文本中只有变量名：

```bash
# APK 签名
apksigner sign --ks "$HOME/.android/release.jks" \
  --ks-pass env:DSH_CRED_KEYSTORE_PASS \
  --ks-key-alias release --out app-signed.apk app.apk

# 配置 GitHub repository secret
GH_TOKEN="$DSH_CRED_GH_TOKEN" gh secret set SIGNING_KEY --body "$DSH_CRED_SIGNING_KEY"

# 写入本地 .env
printf 'DB_PASSWORD=%s\n' "$DSH_CRED_DB_PASSWORD" > .env
```

Shell 输出即使回显了凭据值，工具结果脱敏后也只会留下 `[REDACTED:<label>]`。

`refs` 和 `extraSecrets` 之外的随机字符串不会进入精确词表：它们只能依靠形状规则或工具守卫。需要精确覆盖时把值加入 `refs`（通过 DSH 设置或编辑 `$DSH_HOME/.credentials.yaml`），或加入 `extraSecrets`。环境变量自动发现只检查按 `_` 分词后包含 `KEY`/`TOKEN`/`SECRET`/`PASS`/`AUTH` 等敏感段的变量名。

`credentials` 服务的 records 只用于脱敏词表，不会注入 shell。

## 配置

在 profile 的 `cordis.patch.yml` 中覆盖 `credential-shield` 行的 `config`：

```yaml
- id: credential-shield
  config:
    enabled: true
    failMode: closed            # closed | open
    minLength: 6                # 短于此长度的值不进入脱敏词表
    shapeRules: true
    encodedVariants: true       # 为已知值额外匹配 URL/base64/hex/JSON 转义形式
    credentialsFile: ''         # 默认 $DSH_HOME/.credentials.yaml
    readDotEnv: false           # 额外读取 $DSH_HOME/.env 与当前工作目录 .env
    includeRecords: true
    blockCredentialReads: true
    extraSecrets: []            # 字符串数组，或 { name, value } 数组
    protectedPaths:             # 覆盖默认列表
      - .credentials.yaml
      - .ssh/id_rsa
      - .aws/credentials
    shell:
      enabled: true
      prefix: DSH_CRED_
      include: ['*']            # 按 ref 名过滤，'*' 表示全部
      exclude: []
    prompt:
      enabled: true             # 在系统提示中列出可用变量名
    env:
      include: true             # 自动收录敏感命名的环境变量
```

未列出的字段使用默认值。`protectedPaths` 整体替换默认列表；`.credentials.yaml`/`.credentials.yml` 路径始终作为硬拦截项保留。

## 已知边界

- 不重写已经存在的会话日志。旧会话里的明文仍留在磁盘上，但后续模型请求会在适配器边界被替换；彻底清理旧日志需要单独迁移。
- 不在 `refs`、records、敏感环境变量或 `extraSecrets` 中，又不符合已知形状的随机串无法识别。
- `minLength` 默认 6。长度不足的凭据不参与脱敏，加载时按名字记一条警告；短口令需要调低该值。
- 图片和截图不做 OCR，图片内的凭据无法识别。
- shell 子进程必须拿到真实值才能签名或设置 secret。模型只看到变量名，但无法阻止一个故意对值做任意变换后再输出的命令；需要更强隔离时应限制可执行命令，或通过 `shell.include`/`shell.exclude` 收窄可用的变量。
- 远端 exec host 不接收 `DSH_*` 环境变量，这种场景下环境变量引用不可用；请求边界和结果脱敏仍然生效。
- adapter 包装依赖 `LlmRuntime.adapters` 内部注册表。当前支持范围为 DSH 0.3.x；0.4.0-rc.1 已实测可加载，DSH 主版本升级后需要重新确认。
- credentials records 中字段名不带 secret/token 语义的值可能不在脱敏词表内。

## 许可证

MIT，见 [LICENSE](LICENSE)。
