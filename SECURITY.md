# Security Policy

usecvislib-mcp is a Model Context Protocol (MCP) server that exposes the USecVisLib security visualization library to AI agents; we take vulnerability reports against it seriously and ask reporters to follow the coordinated-disclosure process below.

## Supported Versions

Security fixes land on the latest released minor version. Older versions do not receive backports.

| Version | Supported |
|---------|-----------|
| 0.4.x   | Yes       |
| < 0.4   | No        |

## Reporting a Vulnerability

**Do not open a public issue for security vulnerabilities.** Use one of the private channels below.

**Preferred — GitHub Private Security Advisory:**
[github.com/vulnex/usecvislib-mcp/security/advisories/new](https://github.com/vulnex/usecvislib-mcp/security/advisories/new)

**Alternative — Email:** security@vulnex.com

Please include:

- A description of the issue and its impact
- Steps to reproduce (proof-of-concept welcome), including the tool name and arguments involved
- The usecvislib-mcp version affected (`pip show usecvislib-mcp`) and whether you ran it from the Docker image
- Your platform and Python version
- The transport in use (`stdio`, `sse` or `streamable-http`) and the relevant `USECVISLIB_MCP_*` settings (never include API key values)
- The MCP client or agent that drove the server
- The USecVisLib version it ran against (`pip show usecvislib`)
- Whether you intend to disclose publicly, and on what timeline

## What to Expect

- **Acknowledgement** within 3 business days of report.
- **Initial assessment** (severity, scope, fix path) within 7 business days.
- **Fix and release** target: 30 days for critical/high, 90 days for medium/low. We will keep you informed if a fix needs longer.
- **Disclosure** is coordinated — we credit the reporter in the release notes unless you ask otherwise, and we will not publish details until a patched release is available.

We do not run a paid bug bounty program at this time.

## Scope

In scope:

- Path traversal or arbitrary file read/write through tool arguments or resource URIs — for example escaping `USECVISLIB_MCP_ALLOWED_INPUT_DIRS` in the binary analysis tools, escaping the templates directory through `usecvislib://templates/...`, or steering where output files are written
- Command or code execution through tool input, including bypassing the method allowlists used for analysis and build dispatch
- Authentication bypass on the HTTP transports (`sse`, `streamable-http`), or unauthenticated network exposure in the shipped configuration (defaults and the `Dockerfile`)
- Denial of service through tool input that gets past the configured limits (config size, tool timeout, rate limit, batch size)
- Secrets, API keys, or internal file paths leaking into tool output, error messages, or logs
- Weaknesses in the Docker image as shipped (for example running as root or exposing unintended files)

Out of scope:

- Vulnerabilities in MCP clients or AI agents that connect to the server — report those to their maintainers.
- Vulnerabilities in USecVisLib itself (config parsing, rendering, its external renderers) — report those at [github.com/vulnex/usecvislib](https://github.com/vulnex/usecvislib), where they are in scope.
- Prompt injection of the agent through content the user chose to render (diagram labels, config text, Mermaid source) that the server echoes back in its results.
- Deployments that change shipped security settings, such as setting `USECVISLIB_MCP_ALLOW_NO_AUTH=true`, raising or disabling the size, timeout, or rate limits, or binding an HTTP transport to a public interface without an API key.
- Issues that require an attacker to already have write access to the server's environment, configuration, output/temp directories, or the installed USecVisLib package.
- Social-engineering attacks against VULNEX maintainers.

## Hardening Stance

usecvislib-mcp is built defense-first:

- **Local by default.** The default transport is `stdio`, which opens no network listener. The HTTP transports bind to `127.0.0.1` unless `USECVISLIB_MCP_HOST` says otherwise.
- **HTTP requires authentication.** With `sse` or `streamable-http`, the server refuses to start unless `USECVISLIB_MCP_API_KEY` is set or `USECVISLIB_MCP_ALLOW_NO_AUTH=true` is set explicitly (and then logs a warning). Bearer tokens are checked against a SHA-256 hash of the key with a constant-time comparison. Only `/health`, which returns a fixed status, answers without a token.
- **Container runs as a non-root user.** The `Dockerfile` switches to `appuser` before starting the server. It binds the HTTP transport to all interfaces inside the container, so the authentication requirement above applies: the image will not start without an API key unless no-auth is opted into.
- **Input file paths are validated.** Only the binary analysis tools take a file path. The path is rejected if it contains null bytes, is resolved through symlinks, must be an existing regular file, and must fall inside `USECVISLIB_MCP_ALLOWED_INPUT_DIRS` when that variable is set. When it is not set, those tools can read any file the server process can read; the server logs a warning at startup when an HTTP transport runs without it. Set it for any HTTP deployment.
- **Output locations are chosen by the server.** No tool argument sets an output path: each result is written to the output directory under a fixed prefix plus a random UUID, with the format checked against an allowlist. Template resource names are restricted to safe characters and confined to the templates directory.
- **Private working directories.** Output and temp directories default to per-user paths, are created with owner-only permissions (`0700`), and trigger a warning if owned by another user. Temporary config files are deleted after each call, and output files are removed after `USECVISLIB_MCP_OUTPUT_TTL_SECONDS` (default one hour).
- **No shell, no dynamic dispatch beyond an allowlist.** The server's own code runs no shell commands and makes no outbound network requests; analysis and build methods are invoked only from fixed allowlists.
- **Resource limits.** Configs and Mermaid source are capped at `USECVISLIB_MCP_MAX_CONFIG_SIZE` (10 MiB default), tool calls time out after `USECVISLIB_MCP_TOOL_TIMEOUT` (300 s default), calls are rate-limited per tool (60 per minute by default, per client IP on HTTP), batches are capped at 100 configs and 8 workers, and numeric parameters such as image size and node counts are range-checked.
- **No secrets or internal paths in errors or logs.** Error results strip absolute file paths and traceback locations. Logs go to stderr and record the tool name, status, and duration, not tool arguments or the API key.

If a contribution would weaken any of the above, expect it to be declined regardless of feature value.
