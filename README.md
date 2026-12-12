# Sandboxed Local Ollama Agent (Pure PowerShell)

A self-contained Windows PowerShell terminal agent for local Ollama models with:

- **Strict Win32-enforced filesystem sandboxing** (recursive read-only access inside one allowed subdirectory, blocking breakout attempts)
- **Opt-in web search & webpage fetching** (zero-config DuckDuckGo search + SSRF-hardened `web_fetch`, enabled with `-AllowWebSearch`)
- **Opt-in local image generation** (`generate_image` via `stable-diffusion.cpp`'s `sd-server`, enabled with `-AllowImageGen`)
- **Streaming `/api/chat` support** (live `thinking` and `content` tokens + multi-turn tool calling)
- **Extensible tool registry** (add tools inline or drop `*.ps1` plugins into `tools\`)
- **Zero external dependencies** (works on Windows PowerShell 5.1 and PowerShell 7+)

---

## Files

| File | Purpose |
| --- | --- |
| `habilis.ps1` | Main script: Win32 sandbox engine, tool registry, built-in file tools, Ollama client, and interactive terminal loop |
| `tools\web_search.ps1` | Official opt-in web extension providing `web_search` (DuckDuckGo) and SSRF-hardened `web_fetch` (enabled via `-AllowWebSearch`) |
| `tools\image_gen.ps1` | Official opt-in image generation extension (`generate_image`) backed by `stable-diffusion.cpp` `sd-server` (enabled via `-AllowImageGen`) |
| `README.md` | Usage, security design, extension guide, and Ollama/GGUF notes |

---

## Quick Start

1. Make sure Ollama is running locally (`http://localhost:11434`) and note your imported model name via `ollama list`.
2. Launch the agent pointing at the single directory you want the model to see:

```powershell
.\habilis.ps1 -Model "your-model-name" -SandboxRoot "D:\AIWorkspace"
```

Show thinking tokens live in dark gray:

```powershell
.\habilis.ps1 -Model "your-model-name" -SandboxRoot "D:\AIWorkspace" -ShowThinking
```

Enable opt-in UTF-8 file writing (`write_file`):

```powershell
.\habilis.ps1 -Model "your-model-name" -SandboxRoot "D:\AIWorkspace" -AllowWrite
```

Enable opt-in web search & webpage fetching (`web_search`, `web_fetch`):

```powershell
.\habilis.ps1 -Model "your-model-name" -SandboxRoot "D:\AIWorkspace" -AllowWebSearch
```

Enable opt-in local image generation (`generate_image` via `stable-diffusion.cpp` `sd-server`):

```powershell
.\habilis.ps1 -Model "your-model-name" -SandboxRoot "D:\AIWorkspace" -AllowImageGen
```

### Parameters

| Parameter | Default | Description |
| --- | --- | --- |
| `-Model` | `qwen4-accuracy` | Ollama model name (from `ollama list`) |
| `-SandboxRoot` | `.\sandbox` *(next to `habilis.ps1`)* | Root directory the model is strictly confined to |
| `-OllamaUrl` | `http://localhost:11434` | Ollama API base URL |
| `-ToolsDir` | `.\tools` | Optional folder of `*.ps1` plugin scripts auto-loaded at startup |
| `-SystemPrompt` | `.\systemprompt` + generic tool instructions | Custom system prompt override; when omitted, reads gitignored `systemprompt` (if present) and appends generic workspace/tool instructions |
| `-ShowThinking` | `$false` | Display model `thinking` tokens live in the console |
| `-Think` | *(omitted)* | Optional Ollama `think` parameter (`true`, `false`, `low`, `medium`, `high`, `max`). Omitted by default to respect your Modelfile |
| `-AllowHardLinks` | `$false` | Allow reading files with NTFS link count > 1 (blocked by default; always blocked for writes) |
| `-AllowWrite` | `$false` | Opt-in write access via `write_file` (read-only by default) |
| `-AllowWebSearch` | `$false` | Opt-in web access via `web_search` and `web_fetch` (disabled by default) |
| `-AllowImageGen` | `$false` | Opt-in local image generation via `generate_image` (`tools\image_gen.ps1`); saves validated PNG/JPEG/WebP files inside `-SandboxRoot` without requiring `-AllowWrite` |
| `-SdServerUrl` | `$env:SD_SERVER_URL` or `http://127.0.0.1:1234` | Base URL for `stable-diffusion.cpp` `sd-server` |
| `-UnloadLlmForImageGen` | `$false` | Unload the Ollama model (`keep_alive: 0`) before calling `sd-server` to free VRAM on single-GPU systems |
| `-TestWrite` | `$false` | With `-AllowWrite`, write and read back a test file then exit before loading plugins or connecting to Ollama |
| `-MaxToolRounds` | `15` | Max sequential tool-calling iterations per user prompt |
| `-TimeoutMinutes` | `15` | HTTP timeout per turn (generous for large/accuracy-tuned local models) |

### Interactive Commands

- `/tools` — list all registered tools
- `/think` — toggle displaying thinking tokens live
- `/clear` — reset conversation history (keeps system prompt)
- `/help` — show command list
- `/exit` or `/quit` — exit

---

## Built-in Tools

All paths accepted and returned by these tools are **relative to `-SandboxRoot`**:

1. **`list_files(path?, recursive?, pattern?, max_results?)`**
   Lists subdirectories and files recursively (default up to 200 entries, cap 500) with optional wildcard filtering (e.g., `*.md`, `*.cs`).
2. **`read_file(path, start_line?, max_lines?)`**
   Reads text files (including UTF-8 and BOM-marked UTF-16/UTF-32) with line numbers, binary-file detection (rejects NUL-byte binaries), pagination via `start_line`, and a 64 KB cap per call so large files do not blow out KV cache/context.
3. **`search_files(query, path?, file_pattern?, regex?, case_sensitive?, max_results?)`**
   Recursively searches text or `.NET` regex across sandbox files (skips binaries and files > 5 MB; 250 ms regex timeout to prevent ReDoS).
4. **`write_file(path, content, overwrite?)`** *(only registered when `-AllowWrite` is passed)*
   Writes a UTF-8 text file into an existing sandbox directory via `NtCreateFile` with `OBJ_DONT_REPARSE` relative to a verified root handle; requires `overwrite=true` to replace an existing file and blocks hard links and reparse points.

### Bundled Web Extension (`tools\web_search.ps1`)

Off by default; pass `-AllowWebSearch` to enable (zero-config, no API key required):

5. **`web_search(query, max_results?, time_range?, region?)`**
   Searches the web via DuckDuckGo (`html.duckduckgo.com` with automatic fallback to `lite.duckduckgo.com`), strips ads, unwraps redirect URLs, and returns titles, URLs, and snippets (default 5, max 10).
6. **`web_fetch(url, start_char?, max_chars?)`**
   Fetches and extracts readable text from a public `http://` or `https://` URL with pagination (`default 16000`, `max 65536` chars). Enforces SSRF protection by rejecting non-HTTP schemes, embedded credentials, `localhost`, and private/loopback/link-local/CGNAT/non-global IPv4 & IPv6 addresses on both the initial URL and every HTTP redirect; disables cookies and default credentials; rejects binary/non-text responses; and caps raw downloads at 2 MB.

### Bundled Image Generation Extension (`tools\image_gen.ps1`)

Off by default; pass `-AllowImageGen` to enable (requires a running [`stable-diffusion.cpp`](https://github.com/leejet/stable-diffusion.cpp) `sd-server` instance, e.g. `sd-server.exe --model-dir .\models`):

7. **`generate_image(prompt, path?, size?, format?, negative_prompt?, steps?, cfg_scale?, seed?, overwrite?)`**
   Calls `sd-server`'s `POST /v1/images/generations` endpoint (passing optional `negative_prompt`, `seed`, `steps`, and `cfg_scale` via `sd_cpp_extra_args`, while stripping any model-supplied `<sd_cpp_extra_args>` tags from the prompt). Saves validated PNG/JPEG/WebP files strictly inside `-SandboxRoot` via `OllamaSandboxFsV5.WriteImage` (enforcing extension + binary magic signature, `NtCreateFile` + `OBJ_DONT_REPARSE`, and single-link checks without enabling `write_file`). Optional `$env:SD_SERVER_API_KEY` is sent as a Bearer token when set; pass `-UnloadLlmForImageGen` on single-GPU machines to unload Ollama (`keep_alive: 0`) before each generation.

---

## Sandbox Security Model

`OllamaSandboxFsV5` (compiled in-memory via `Add-Type`) enforces defense-in-depth containment against untrusted paths emitted by an LLM:

- **Pre-open lexical checks**: rejects NUL bytes, invalid filename characters (including `*`/`?` wildcards), trailing dots/spaces on path segments, drive letters and NTFS Alternate Data Streams (`:`), rooted/UNC/extended paths (`\...`, `\\...`, `\\?\...`), `..` parent traversal, and reserved Windows DOS device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`, with or without extensions).
- **No symlink/junction traversal or existence oracle**: checks each path component for `IO_REPARSE_TAG_SYMLINK` and `IO_REPARSE_TAG_MOUNT_POINT` before opening the leaf, so probing `junction\nonexistent` fails identically to `junction\secret`.
- **Win32 handle pinning (anti-TOCTOU)**: opens files with `CreateFileW` (reads) or `NtCreateFile` with `OBJ_DONT_REPARSE` (writes), verifies `GetFileType == FILE_TYPE_DISK`, checks `GetFinalPathNameByHandleW(..., VOLUME_NAME_DOS)` starts with the canonical sandbox root, blocks NTFS hard links (`NumberOfLinks > 1`) unless `-AllowHardLinks` is passed for reads (always blocked for writes), and reads/writes directly via that already-verified `SafeFileHandle`.
- **OneDrive compatibility**: during recursive enumeration and reads, symlinks and junctions are skipped/blocked, while other reparse points (such as OneDrive Files On-Demand cloud placeholders) are permitted **only** if `GetFinalPathNameByHandleW` still resolves inside the canonical sandbox root. Writes block all reparse points via `OBJ_DONT_REPARSE`.

---

## Extending with New Tools

Create a `*.ps1` file inside `tools\` next to `habilis.ps1` (or call `Register-AgentTool` directly in the script):

```powershell
Register-AgentTool `
    -Name 'my_tool' `
    -Description 'Concise description telling the model when to call this tool.' `
    -Properties ([ordered]@{
        input_text = [ordered]@{ type = 'string'; description = 'Input value.' }
    }) `
    -Required @('input_text') `
    -Handler {
        param($ArgsObj)
        $val = [string](Get-JsonProp $ArgsObj 'input_text' '')
        return "Result for: $val"
    }
```

See `tools\web_search.ps1` for a full plugin example (registering `web_search` and `web_fetch`).

---

## Notes for Custom GGUF Models in Ollama (e.g., Qwen4 GGUF)

- **Preserves your tuning**: `habilis.ps1` intentionally omits `options` in `/api/chat` requests so your Ollama Modelfile parameters (temperature, `num_ctx`, repeat penalty, etc.) stay intact.
- **Tool-calling capability check**: On startup, the script calls `POST /api/show` and warns if Ollama does not list `tools` under `capabilities`. For custom GGUF imports, Ollama requires a tool-capable `TEMPLATE` in the Modelfile (`ollama show <model> --modelfile`). If `/api/chat` returns HTTP 400 (`does not support tools`), update the Modelfile's `TEMPLATE` to a Qwen tool-calling template and recreate the model with `ollama create`.
- **What is a GGUF?** GGUF (*GGML Unified Format*) is the binary container format used by `llama.cpp` and Ollama that bundles model metadata (architecture, tokenizer, chat template) together with memory-aligned, typically quantized tensor weights (such as `Q4_K_M`, `Q8_0`, or `BF16`) so models can be `mmap`'d quickly and split across GPU VRAM and system RAM.
