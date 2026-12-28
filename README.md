# mcplock-rattle

Full zero-dependency **MCP security firewall** built in **Anthropic Rattle** (`anthropics/rattle`),
combining:
- **`//:mcplock_kernel`** — pure zero-IO, zero-heap policy kernel written in plain Rattle with full AnTT functional proofs down to x86-64 machine bytes (`12/12` obligations discharged by `grind_qf`, `2/2` mutations rejected).
- **`//app:mcplock`** — full 12-module CLI (`4,402 LOC` Rust dialect, zero external crates, zero `unsafe`, zero `proved = False`) safety-proved by Rattle, delegating every core policy, budget, loop, secret-exfil, taint, response-size, and prompt-injection decision straight to `mcplock_kernel`.
- **`//check:mcplock_kernel_check`** — `82 KB` static-pie kernel smoke binary.

> **Status: VERIFIED (kernel theorem + full-app safety proof + machine-code verdicts passed).**
> Bootstrapped `anthropics/rattle` commit `3237c1496bb7566637d2bacf51c67d8c984d4e56` (`./bootstrap.sh`,
> Stages 0–5 equal, `BOOTSTRAP_EXIT_CODE=0`, 3h 31m 39s) on `rattle-bench` (`n2d-standard-16`,
> `us-central1-a`, GCP VM, now **deleted** after archiving).
> Compiler SHA-256: `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0`.
> Archived locally:
> - `bin/mcplock-x86_64-linux` (`813 KiB`, `o3 = True`, SHA-256 `34fb7ed7...25da8c`)
> - `bin/mcplock_kernel_check-x86_64-linux` (`82 KiB`, SHA-256 `758e3c3a...499b0`)
> - `archive/PROVENANCE.txt`, `archive/mcplock-rattle-proofs.tgz` (`9.7M` theorems/verdicts/`needs*.oantt`/`MODULE.bazel.lock`), `archive/rattle-compiler-x86_64-linux.gz` (`48M` compressed compiler)

## Layout (`4,741 LOC` total)
- **Verified policy kernel (`339 LOC`):** `src/lib.rt` (163), `specs/Lib.antt` (57), `proofs/Lib.antt` (31), `check/src/main.rt` (88).
- **Full CLI app (`4,402 LOC`, zero external deps):** `app/src/sha256.rs` (105), `json.rs` (609 incl. O(1) `canonical_len_bounded`), `config.rs` (468), `scanner.rs` (547), `lockfile.rs` (366), `audit.rs` (273), `taint.rs` (525), `demo.rs` (168), `redteam.rs` (263), `filter.rs` (312), `http_proxy.rs` (354), `main.rs` (412).

## Honest Scope Gaps vs Rust / Blood
- **`mcplock wrap -- <cmd>`** (spawning an arbitrary child MCP server directly): unavailable because Rattle's `os::linux` has no `fork`, `vfork`, `clone`, `execve`, or `wait4` syscalls. `mcplock filter` covers piped stdio JSON-RPC (`newline` and LSP `Content-Length`) and bidirectional `--to-server FIFO --from-server FIFO` proxying without unsafe foreign FFI.
- **HTTPS / TLS upstreams:** rejected explicitly (no audited TLS stack). Terminate TLS externally.
- **SQLite:** replaced by zero-dependency append-only JSONL (`mcplock-audit.jsonl`).
- **Compiler trust boundary:** Rattle's bootstrap reports *"Stages 4 and 5 are equal. The compiler is build/rattle, and no theorem covers it."*

## Verified Measurements (`2026-12-28`, `rattle-bench`, `AMD EPYC 7B13`, 16 vCPUs, AVX2)
- **Cold `//:mcplock_kernel`:** `107.021 s` (6 actions, includes first-time `@rattle//library/core:core`).
- **Cold `//check:mcplock_kernel_check`:** `141.542 s` (48 actions, includes `alloc`, `heap`, `os`, `std`, `checked_linux_logic`, verdict).
- **Cold `//app:mcplock` (fastbuild, proved):** `47.561 s` (9 actions, 32 cache hits).
- **`//app:mcplock` `o3 = True`:** `6.372 s` verdict-only (before edit); **`58.44 s`** full rebuild + theorem + verdict after adding `canonical_len_bounded`.
- **Same-host cold release builds (`AMD EPYC 7B13`, 16 vCPU):** Rust `81.73 s`, Blood `21.95 s`, Rattle app `47.56 s` / rebuild `58.44 s` (+ `3h 31m 39s` one-time bootstrap).
- **Warm incremental `//:mcplock_kernel`:** `2.462 s`; mutation rejections in `2.453 s` (off-by-one budget at `u64::MAX`) and `2.499 s` (taint ordered after early return).
- **Binaries (static-pie x86-64 ELF, not stripped):**
  - `check/mcplock_kernel_check`: **`83,688 B` (`82 KiB`)** (`text=46,801`, `data=96`, `bss=268,557,088` virtual).
  - `app/mcplock` (fastbuild): **`768,976 B` (`751 KiB`)** (`text=678,905`, `data=12,048`, `bss=268,557,248` virtual).
  - `app/mcplock` (`o3 = True`, tightened RT-15): **`832,928 B` (`813 KiB`)** (`text=767,785`, `data=11,888`, `bss=268,577,104` virtual — **8.3× smaller** than Rust `6,936,312 B` and Blood `6,994,336 B`).
- **Kernel smoke runtime (10 runs):** exit `0`, min `0.265 ms`, median `0.329–0.360 ms`, max `0.581 ms`.
- **Same-host 5-run `demo` medians (`AMD EPYC 7B13`):**
  - Rust: wall **`34.54 ms`** (`33.44–40.23`), setup `10.15`, attacks `1.45 / 1.77 / 1.51 / 1.37 ms`, `rusqlite` WAL avg `1.49 ms`.
  - Blood: wall **`54.69 ms`** (`52.78–55.00`), setup `5.60`, attacks `5.22 / 5.05 / 4.92 / 4.87 ms`, inner avg `0.03 ms` (~5 ms ext4 `bsqlite` sync).
  - Rattle (`o3`): wall **`1.05 ms`** (`0.98–1.19`), setup `0.12`, attacks `0.05 / 0.02 / 0.01 / 0.00 ms`, JSONL avg **`0.02 ms`**.
- **Same-host 10-run `redteam` (`15/15` blocked):**
  - Rust: wall **`14.73 ms`** (`14.23–16.10`), RT-15 `0.96 ms`.
  - Blood: wall **`49.53 ms`** (`48.57–49.73`), RT-15 `0.32 ms`.
  - Rattle (`o3`, before `canonical_len_bounded`): wall `3.75 ms` (`3.65–4.23`), RT-15 `0.92 ms`.
  - Rattle (`o3`, tightened `canonical_len_bounded`): wall **`3.10 ms`** (`2.95–3.66`), RT-01 `0.03 ms`, RT-02 `0.02 ms`, **RT-03..15 ALL `0.00 ms`**.
- **Real MCP server E2E (`@modelcontextprotocol/server-filesystem 2.6.0`, Node `v24.24.0`, 18 tools):**
  - Rust `wrap`: **PASS** (`294 ms` incl. Node startup).
  - Blood `wrap`: **PASS** (`326 ms` incl. Node startup).
  - Rattle `filter` (FIFO relay): **PASS** (`262 ms` incl. Node startup + FIFO relay).
  - Canonical SHA-256 lockfile parity: **18/18 identical** (`rust == blood == rattle == True`).
  - JSON-RPC `-32001` error schema drift (`data.reason`/`data.hint`) caught during real-server E2E, aligned to match Rust & Blood (`[mcplock:<code>] <hint>`, `data.mcplock_code`, `data.steering_hint`), rebuilt (`57.67 s`, `832,928 B`), and re-verified across all 3 binaries against Node `v24.24.0` + `@modelcontextprotocol/server-filesystem 2.6.0` (18/18 SHA-256 parity + strict `-32001` schema equality).
- **E2E suite passed (100%):** `init` (create / no-clobber / `--force`), `unknown`/`wrap` exit `2`, `filter` newline + custom YAML (`strict`, `POLICY_DENY`, `REDACT`, `RESPONSE_TOO_LARGE`, `TAINTED_SINK_BLOCKED`, `BUDGET_EXCEEDED`), `logs --blocked --limit 2`, `stats`, LSP `Content-Length` framing, exact SHA-256 canonical JSON pin match vs Python `hashlib`, bidirectional FIFO proxy + unsolicited notification passthrough + redaction + deny, `http` proxy (`https://` rejected, `/health`, `405`, `400`, `502`, forwards `Authorization` & `Mcp-Session-Id`, `REDACT`, `PROMPT_INJECTION`, `TAINTED_SINK_BLOCKED`).

## Reproducing From Archives
`rattle-bench` and its 100 GB boot disk have been deleted (`Listed 0 items.` for both instances and disks). To reproduce later on an x86-64 Linux host with AVX2:
- Check out `anthropics/rattle` at `3237c1496bb7566637d2bacf51c67d8c984d4e56` (recorded in `archive/PROVENANCE.txt` alongside `MODULE.bazel.lock` inside `archive/mcplock-rattle-proofs.tgz`), or reuse the archived `archive/rattle-compiler-x86_64-linux.gz` (`build/rattle`, SHA-256 `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0`).
- Build and run:
```sh
bazel build :mcplock_kernel //check:mcplock_kernel_check //app:mcplock && ./bazel-bin/app/mcplock demo && ./bazel-bin/app/mcplock redteam
```

Bootstrap log archived at `logs/rattle-bootstrap.log`.

## License

Copyright 2026 Prashant Deshpande. All rights reserved.

This repository is published for research and benchmark reproducibility only. No license is granted to use, copy, modify, distribute, or build commercial products from this code. The upstream Rust CLI [`mcplock`](https://github.com/pde201/mcplock) is licensed separately under Apache-2.0.
