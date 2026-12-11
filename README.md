# Sandboxed Local Ollama Agent (Pure PowerShell)

A self-contained Windows PowerShell terminal agent for local Ollama models with:

- **Strict Win32-enforced filesystem sandboxing** (recursive read-only access inside one allowed subdirectory, blocking breakout attempts)
- **Streaming `/api/chat` support** (live `thinking` and `content` tokens + multi-turn tool calling)
- **Extensible tool registry** (add tools inline or drop `*.ps1` plugins into `tools\`)
- **Zero external dependencies** (works on Windows PowerShell 5.1 and PowerShell 7+)

---

## Files

| File | Purpose |
| --- | --- |
| `Ollama-Agent.ps1` | Main script: Win32 sandbox engine, tool registry, built-in file tools, Ollama client, and interactive terminal loop |
| `tools\web_search.ps1.example` | Commented drop-in plugin example for adding `web_search` (rename to `web_search.ps1` to enable) |
| `README.md` | Usage, security design, extension guide, and Ollama/GGUF notes |

---

## Quick Start

1. Make sure Ollama is running locally (`http://localhost:11434`) and note your imported model name via `ollama list`.
2. Launch the agent pointing at the single directory you want the model to see:

```powershell
.\Ollama-Agent.ps1 -Model "your-model-name" -SandboxRoot "D:\AIWorkspace"
```

Show thinking tokens live in dark gray:

```powershell
.\Ollama-Agent.ps1 -Model "your-model-name" -SandboxRoot "D:\AIWorkspace" -ShowThinking
```

### Parameters

| Parameter | Default | Description |
| --- | --- | --- |
| `-Model` | *(required)* | Ollama model name (from `ollama list`) |
| `-SandboxRoot` | *(required)* | Root directory the model is strictly confined to |
| `-OllamaUrl` | `http://localhost:11434` | Ollama API base URL |
| `-ToolsDir` | `.\tools` | Optional folder of `*.ps1` plugin scripts auto-loaded at startup |
| `-SystemPrompt` | *(built-in)* | Custom system prompt override |
| `-ShowThinking` | `$false` | Display model `thinking` tokens live in the console |
| `-Think` | *(omitted)* | Optional Ollama `think` parameter (`true`, `false`, `low`, `medium`, `high`, `max`). Omitted by default to respect your Modelfile |
| `-AllowHardLinks` | `$false` | Allow reading files with NTFS link count > 1 (blocked by default) |
| `-MaxToolRounds` | `15` | Max sequential tool-calling iterations per user prompt |
| `-TimeoutMinutes` | `15` | HTTP timeout per turn (generous for large/accuracy-tuned local models) |

### Interactive Commands

- `/tools` — list all registered tools
- `/think` — toggle displaying thinking tokens live
- `/clear` — reset conversation history (keeps system prompt)
- `/help` — show command list
- `/exit` or `/quit` — exit

---

## Built-in Read-Only Tools

All paths accepted and returned by these tools are **relative to `-SandboxRoot`**:

1. **`list_files(path?, recursive?, pattern?, max_results?)`**
   Lists subdirectories and files recursively (default up to 200 entries, cap 500) with optional wildcard filtering (e.g., `*.md`, `*.cs`).
2. **`read_file(path, start_line?, max_lines?)`**
   Reads text files with line numbers, binary-file detection (rejects NUL-byte binaries), pagination via `start_line`, and a 64 KB cap per call so large files do not blow out KV cache/context.
3. **`search_files(query, path?, file_pattern?, regex?, case_sensitive?, max_results?)`**
   Recursively searches text or `.NET` regex across sandbox files (skips binaries and files > 5 MB; 250 ms regex timeout to prevent ReDoS).

---

## Sandbox Security Model

`SandboxFs` (compiled in-memory via `Add-Type`) enforces defense-in-depth containment against untrusted paths emitted by an LLM:

- **Pre-open lexical checks**: rejects NUL bytes, drive letters and NTFS Alternate Data Streams (`:`), rooted/UNC/extended paths (`\...`, `\\...`, `\\?\...`), `..` parent traversal, and reserved Windows DOS device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`, with or without extensions).
- **No symlink/junction traversal or existence oracle**: checks each path component for `IO_REPARSE_TAG_SYMLINK` and `IO_REPARSE_TAG_MOUNT_POINT` before opening the leaf, so probing `junction\nonexistent` fails identically to `junction\secret`.
- **Win32 handle pinning (anti-TOCTOU)**: opens files with `CreateFileW`, verifies `GetFileType == FILE_TYPE_DISK`, checks `GetFinalPathNameByHandleW(..., VOLUME_NAME_DOS)` starts with the canonical sandbox root, blocks NTFS hard links (`NumberOfLinks > 1`) unless `-AllowHardLinks` is passed, and reads directly from that already-verified `SafeFileHandle`.
- **OneDrive compatibility**: during recursive enumeration, symlinks and junctions are skipped outright, while other reparse points (such as OneDrive Files On-Demand cloud placeholders) are permitted **only** if `GetFinalPathNameByHandleW` still resolves inside the canonical sandbox root.

---

## Extending with New Tools

Create a `*.ps1` file inside `tools\` next to `Ollama-Agent.ps1` (or call `Register-AgentTool` directly in the script):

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

See `tools\web_search.ps1.example` for a ready-to-adapt `web_search` plugin (supporting local SearXNG or Brave Search API).

---

## Notes for Custom GGUF Models in Ollama (e.g., Qwen4 GGUF)

- **Preserves your tuning**: `Ollama-Agent.ps1` intentionally omits `options` in `/api/chat` requests so your Ollama Modelfile parameters (temperature, `num_ctx`, repeat penalty, etc.) stay intact.
- **Tool-calling capability check**: On startup, the script calls `POST /api/show` and warns if Ollama does not list `tools` under `capabilities`. For custom GGUF imports, Ollama requires a tool-capable `TEMPLATE` in the Modelfile (`ollama show <model> --modelfile`). If `/api/chat` returns HTTP 400 (`does not support tools`), update the Modelfile's `TEMPLATE` to a Qwen tool-calling template and recreate the model with `ollama create`.
- **What is a GGUF?** GGUF (*GGML Unified Format*) is the binary container format used by `llama.cpp` and Ollama that bundles model metadata (architecture, tokenizer, chat template) together with memory-aligned, typically quantized tensor weights (such as `Q4_K_M`, `Q8_0`, or `BF16`) so models can be `mmap`'d quickly and split across GPU VRAM and system RAM.
