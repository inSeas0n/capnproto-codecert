#!/usr/bin/env python3
"""Cross-platform WSL2/Linux C++17 ASan+UBSan compiler & runner for CapnProtoCodeCert.

Compiles live `capnproto/capnproto@v1.6.1` C++17 translation units (45 TUs across `kj`,
`kj-async`, `kj-http`, `kj-gzip`, and `capnp`) plus `cpp_harness/golden_vectors_parity.cpp`
under `clang++ -std=c++17 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer`
inside an ephemeral `/tmp` build directory (zero writes to repo or `third_party/`).
Unmodified `.o` objects are cached by content SHA-256 in `/tmp/capnp_codecert_obj_cache`
so patched TempDir CVE-reintro cases only recompile affected TUs while staying 100% sound.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import platform
import shlex
import subprocess
import sys
from pathlib import Path

UPSTREAM_TUS = [
    "kj/array.c++",
    "kj/list.c++",
    "kj/common.c++",
    "kj/debug.c++",
    "kj/exception.c++",
    "kj/io.c++",
    "kj/memory.c++",
    "kj/mutex.c++",
    "kj/string.c++",
    "kj/source-location.c++",
    "kj/hash.c++",
    "kj/table.c++",
    "kj/thread.c++",
    "kj/arena.c++",
    "kj/units.c++",
    "kj/encoding.c++",
    "kj/refcount.c++",
    "kj/string-tree.c++",
    "kj/time.c++",
    "kj/filesystem.c++",
    "kj/parse/char.c++",
    "kj/async.c++",
    "kj/async-unix.c++",
    "kj/async-io.c++",
    "kj/async-io-unix.c++",
    "kj/cidr.c++",
    "kj/timer.c++",
    "kj/compat/url.c++",
    "kj/compat/http.c++",
    "kj/compat/gzip.c++",
    "capnp/c++.capnp.c++",
    "capnp/blob.c++",
    "capnp/arena.c++",
    "capnp/layout.c++",
    "capnp/list.c++",
    "capnp/any.c++",
    "capnp/message.c++",
    "capnp/schema.capnp.c++",
    "capnp/stream.capnp.c++",
    "capnp/serialize.c++",
    "capnp/serialize-packed.c++",
    "capnp/schema.c++",
    "capnp/schema-loader.c++",
    "capnp/dynamic.c++",
    "capnp/stringify.c++",
]


def _to_wsl_path(p: Path) -> str:
    s = str(p.resolve()).replace("\\", "/")
    if len(s) >= 2 and s[1] == ":":
        return f"/mnt/{s[0].lower()}{s[2:]}"
    return s


def _run_bash(script: str, cwd: Path, timeout_sec: int = 240) -> subprocess.CompletedProcess[bytes]:
    env = dict(os.environ)
    env["CUDA_VISIBLE_DEVICES"] = "-1"
    env["HIPPO_TELEMETRY"] = "0"
    env["CONNECTOME_DISABLE_LEDGER"] = "1"
    env["ELAN_NO_UPDATE"] = "1"
    env["PYTHONUTF8"] = "1"
    lf_script = script.replace("\r\n", "\n")
    if platform.system() == "Windows":
        wsl_cwd = _to_wsl_path(cwd)
        full_script = f"set -euo pipefail\ncd {shlex.quote(wsl_cwd)}\n{lf_script}\n"
        cmd = ["wsl", "-d", "Ubuntu", "--", "bash", "-s"]
    else:
        full_script = f"set -euo pipefail\n{lf_script}\n"
        cmd = ["bash", "-s"]
    return subprocess.run(cmd, cwd=str(cwd), env=env, input=full_script.encode("utf-8"), capture_output=True, timeout=timeout_sec)


def _header_key(src_root: Path, tu_rel: str) -> str:
    """Hash TU source plus core headers in its component so header patches bust cache cleanly."""
    h = hashlib.sha256()
    h.update((src_root / tu_rel).read_bytes().replace(b"\r\n", b"\n"))
    if tu_rel.startswith("capnp/"):
        for hdr in ("capnp/layout.h", "capnp/arena.h", "capnp/serialize.h", "capnp/schema-loader.h"):
            hp = src_root / hdr
            if hp.is_file():
                h.update(hp.read_bytes().replace(b"\r\n", b"\n"))
    elif tu_rel.startswith("kj/compat/"):
        for hdr in ("kj/compat/http.h", "kj/compat/gzip.h"):
            hp = src_root / hdr
            if hp.is_file():
                h.update(hp.read_bytes().replace(b"\r\n", b"\n"))
    return h.hexdigest()[:16]


def run_cpp_harness(
    repo: Path,
    mode: str,
    invariant: str = "",
    vectors: str = "artifacts/golden_vectors.json",
    report: str = "",
    upstream_src: str = "third_party/capnproto/c++/src",
) -> tuple[int, str]:
    src_root = repo / upstream_src
    pid = os.getpid()
    cache_dir = "/var/tmp/capnp_codecert_obj_v161"
    bin_path = f"/tmp/capnp_codecert_oracle_{pid}_{mode}_{invariant or 'all'}"

    # Build per-TU (tu_rel, obj_path) list keyed on exact content+header digest.
    tu_entries: list[str] = []
    obj_paths: list[str] = []
    for tu in UPSTREAM_TUS:
        key = _header_key(src_root, tu)
        safe = tu.replace("/", "_")
        obj = f"{cache_dir}/{safe}_{key}.o"
        obj_paths.append(obj)
        tu_entries.append(f"{tu}|{obj}")

    flags = (
        "-std=c++17 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer "
        "-DKJ_USE_FIBERS=1 -DKJ_HAS_ZLIB "
        f"-I {shlex.quote(upstream_src)}"
    )
    harness_flags = f"{flags} -Wall -Wextra -Werror"

    run_parts = [
        'ASAN_OPTIONS="detect_leaks=0:abort_on_error=1:halt_on_error=1"',
        'UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1"',
        shlex.quote(bin_path),
        "--mode",
        shlex.quote(mode),
    ]
    if mode == "parity":
        run_parts.extend(["--vectors", shlex.quote(vectors)])
        if report:
            run_parts.extend(["--report", shlex.quote(report)])
    else:
        run_parts.extend(["--invariant", shlex.quote(invariant)])

    entries_blob = "\n".join(tu_entries)
    objs_quoted = " ".join(shlex.quote(o) for o in obj_paths)

    script_lines = [
        f"mkdir -p {shlex.quote(cache_dir)}",
        f"trap 'cd /tmp; rm -f {shlex.quote(bin_path)}' EXIT",
        "cat <<'EOF_TUS' | xargs -P 8 -I{} bash -c '",
        '  entry="$1"; src="$2"; flags="$3"',
        '  tu="${entry%%|*}"',
        '  obj="${entry##*|}"',
        '  if [ ! -f "$obj" ]; then',
        '    tmp="${obj}.tmp.$$"',
        '    if ! clang++ $flags -c "$src/$tu" -o "$tmp"; then',
        '      rm -f "$tmp"',
        '      echo "COMPILE_ERROR_NOT_WITNESS"',
        "      exit 2",
        "    fi",
        '    mv -f "$tmp" "$obj"',
        "  fi",
        f"' _ {{}} {shlex.quote(upstream_src)} {shlex.quote(flags)}",
        entries_blob,
        "EOF_TUS",
        (
            f"if ! clang++ {harness_flags} cpp_harness/golden_vectors_parity.cpp "
            f"{objs_quoted} -lz -lpthread -o {shlex.quote(bin_path)}; then"
        ),
        '  echo "COMPILE_ERROR_NOT_WITNESS"',
        "  exit 2",
        "fi",
        " ".join(run_parts),
    ]
    script = "\n".join(script_lines) + "\n"
    proc = _run_bash(script, repo)
    combined = proc.stdout.decode("utf-8", errors="replace") + proc.stderr.decode("utf-8", errors="replace")
    return int(proc.returncode), combined


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compile and execute live C++17 ASan+UBSan Cap'n Proto oracle")
    parser.add_argument("--repo", default=".")
    parser.add_argument("--mode", default="parity", choices=["parity", "cve-witness"])
    parser.add_argument("--invariant", default="")
    parser.add_argument("--vectors", default="artifacts/golden_vectors.json")
    parser.add_argument("--report", default="")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    if args.mode == "cve-witness" and not args.invariant:
        sys.stderr.write("ERROR: --invariant required in cve-witness mode\n")
        return 2
    rc, out = run_cpp_harness(
        repo=repo,
        mode=args.mode,
        invariant=args.invariant,
        vectors=args.vectors,
        report=args.report,
    )
    sys.stdout.write(out)
    sys.stdout.flush()
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
