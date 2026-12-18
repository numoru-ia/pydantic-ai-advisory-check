# pydantic-ai-advisory-check

Reads a Python project's lockfiles and sources and tells you which of the
Pydantic AI security advisories published on **2026-11-04** and **2026-12-09**
affect the versions you pin, and where your code uses the patterns each
advisory names (a server-side value added to MCP App tool arguments, an MCP URL
with no explicit `id=`, client-submitted history with Google models, `CodeMode`
or deferred tool results, `PlaywrightBrowser` / `CDPBrowser`).

It reads files only. It does not import your code, run an agent, or make any
network call.

Context and the reasoning behind each check:
[numoru.com/en/contributions/pydantic-ai-credenciales-al-navegador](https://numoru.com/en/contributions/pydantic-ai-credenciales-al-navegador).

## Why a separate check

When we checked on 2026-12-17, none of these five advisories was in the GitHub
Advisory Database or OSV, and PyPI's JSON API listed no vulnerabilities for
`pydantic-ai-slim` 2.79.0 or `pydantic-ai-harness` 0.79.0. Scanners that read
those sources (for example `pip-audit` with its defaults) report those versions
as clean. The fixed versions are `pydantic-ai` / `pydantic-ai-slim` **2.80.0**
(or **1.107.12** on the v1 line) and `pydantic-ai-harness` **0.80.0**.

| Advisory | Severity | Affects | Fixed |
|---|---|---|---|
| [GHSA-h696-j8vf-685g](https://github.com/pydantic/pydantic-ai/security/advisories/GHSA-h696-j8vf-685g) (CVE-2026-148142) | medium | `pydantic-ai(-slim)` 2.57.0 – 2.79.0 | 2.80.0 |
| [GHSA-mgmv-r532-pg36](https://github.com/pydantic/pydantic-ai/security/advisories/GHSA-mgmv-r532-pg36) (CVE-2026-142788) | medium | `pydantic-ai(-slim)` 2.57.0 – < 2.60.0 | 2.60.0 |
| [GHSA-hhg5-78fg-8wp7](https://github.com/pydantic/pydantic-ai/security/advisories/GHSA-hhg5-78fg-8wp7) (CVE-2026-148247) | medium | `pydantic-ai(-slim)` 1.106.0 – 1.107.11 and 2.0.0b6 – 2.79.0; `pydantic-ai-harness` 0.65.0 – 0.79.0 | 1.107.12 / 2.80.0 / 0.80.0 |
| [GHSA-985j-fggj-xw7r](https://github.com/pydantic/pydantic-ai/security/advisories/GHSA-985j-fggj-xw7r) (CVE-2026-149781) | medium | `pydantic-ai(-slim)` 2.68.0 – 2.79.0; `pydantic-ai-harness` ≤ 0.79.0 | 2.80.0 / 0.80.0 |
| [GHSA-7rc6-jpf2-2wcw](https://github.com/pydantic/pydantic-ai/security/advisories/GHSA-7rc6-jpf2-2wcw) (CVE-2026-148141) | high | `pydantic-ai-harness` 0.24.0 – 0.79.0 | 0.80.0 |

## Use

```bash
go install github.com/numoru-ia/pydantic-ai-advisory-check/cmd/pydantic-ai-advisory-check@latest

pydantic-ai-advisory-check .            # scan the current project
pydantic-ai-advisory-check -ci .        # exit 2 if a pinned version is affected
pydantic-ai-advisory-check -catalog     # print the advisory table
```

It reads `uv.lock`, `poetry.lock`, `pdm.lock`, `pylock*.toml` and
`*requirements*.txt` (exact `==` pins), and `*.py` files. It skips `.git`,
`.venv`, `venv`, `node_modules` and `site-packages`.

Example (from `examples/demo.sh`, over a fictitious project):

```
FILE                                  PACKAGE              VERSION  STATUS      ADVISORIES
examples/app/uv.lock                  pydantic-ai-harness  0.78.2   vulnerable  GHSA-hhg5-78fg-8wp7(fixed 0.80.0) GHSA-985j-fggj-xw7r(fixed 0.80.0) GHSA-7rc6-jpf2-2wcw(fixed 0.80.0)
examples/app/uv.lock                  pydantic-ai-slim     2.79.0   vulnerable  GHSA-h696-j8vf-685g(fixed 2.80.0) GHSA-hhg5-78fg-8wp7(fixed 2.80.0) GHSA-985j-fggj-xw7r(fixed 2.80.0)
examples/app/worker-requirements.txt  pydantic-ai-slim     2.80.0   ok          -

code that matches an advisory's conditions (review, not a verdict):
WHERE                        PATTERN                ADVISORY             PINNED VERSION
examples/app/app/chat.py:8   client-history-google  GHSA-hhg5-78fg-8wp7  affected
examples/app/app/chat.py:13  mcp-apps-hook          GHSA-h696-j8vf-685g  affected
examples/app/app/chat.py:21  mcp-url-no-id          GHSA-mgmv-r532-pg36  patched or not pinned
```

## What the code hints mean, and what they don't

A hint is a line worth reading, not a finding. The scanner matches text:

- `mcp-apps-hook`: the file uses `VercelAIAdapter` or `AGUIAdapter` **and**
  `before_tool_execute`, `wrap_tool_execute` or `WrapperToolset`. GHSA-h696
  applies only if that hook adds a value to the arguments of a tool that renders
  an MCP App. Per the advisory, put such credentials in
  `MCPToolset(process_tool_call=...)` or the MCP client's transport headers.
- `mcp-url-no-id`: an `MCP(...)` call with `url=` and no `id=`. GHSA-mgmv
  applies only if the URL's last path segment holds a credential and the server
  exposes MCP Apps tools streamed through a UI adapter. Rotate any such
  credential, as the advisory says.
- `client-history-google`: a UI adapter or `sanitize_messages` in a file that
  also names `GoogleModel`, `GoogleInteractionsModel`, `google-gla:` or
  `google-vertex:`. The model may be configured elsewhere, so a missing hint is
  not proof that GHSA-hhg5 does not apply.
- `codemode-deferred`: `CodeMode`, `HandleDeferredToolCalls`,
  `delegated_results` or `forward_deferred_calls=True`.
- `browser`: `PlaywrightBrowser` or `CDPBrowser`. Even after 0.80.0 the advisory
  lists paths the fix does not cover; it recommends a network egress filter.

"PINNED VERSION: affected" means some lockfile under the scanned paths pins a
version that the advisory covers; the tool does not map files to the
environment they run in.

## Limits

- The catalog is a snapshot taken on 2026-12-17 from the advisories above. New
  advisories will not appear until the table is updated; check the
  [advisories page](https://github.com/pydantic/pydantic-ai/security/advisories).
- Ranges in `pyproject.toml` (`>=2.57`) are not resolved: scan the lockfile.
- Version comparison follows PEP 440 for release segments and `a`/`b`/`rc`
  pre-releases; post, dev and local parts are ignored.

## Development

```bash
gofmt -l . && go vet ./... && go test -race -cover ./...
go build -o bin/ ./cmd/... && ./examples/demo.sh
```

Everything under `examples/` is fictitious: no customer data, no real endpoint,
no credential.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Not affiliated with
Pydantic.
