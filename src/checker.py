#!/usr/bin/env python3
"""connector-checker

Static checker for Muse custom connector definitions (connector.yaml /
CONNECTOR.md) and SKILL.md files. Scans read-only with rules R1-R5 and
reports findings; also provides fingerprint locking (lock) and change
detection (check) based on normalized SHA-256 hashes.

Dependencies: Python standard library + PyYAML (used for structural
scanning when a file parses as YAML). Target files are never modified.
"""

import argparse
import hashlib
import json
import re
import sys
import time
from pathlib import Path

try:
    import yaml  # PyYAML
except ImportError:  # pragma: no cover
    yaml = None

# ---------------------------------------------------------------- rules

SENSITIVE_KEY_RE = re.compile(
    r"(api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|"
    r"client[_-]?secret|secret|password|passwd|private[_-]?key|credential|bearer)",
    re.IGNORECASE,
)

PLACEHOLDER_RE = re.compile(
    r"^(\$\{|{{|<%|<|env[:.]|os\.environ|process\.env|your[_-]|x{3,}|\*{2,}|"
    r"redacted|placeholder|example|dummy|sample|changeme|todo|tbd|null|none|~|"
    r"test[_-]?key|fake)",
    re.IGNORECASE,
)

# key: value / key = value の形式を行内から探す (文中に埋め込まれた代入も対象)。
# キー自体に機密系の語を含む場合だけを拾う。
KV_SEARCH_RE = re.compile(
    r"""["']?([A-Za-z0-9_.\-]*(?:api[_-]?key|access[_-]?token|auth[_-]?token|"""
    r"""refresh[_-]?token|client[_-]?secret|secret|password|passwd|"""
    r"""private[_-]?key|credential|token)["']?[A-Za-z0-9_.\-]*)["']?\s*[:=]\s*["']?([^\s"'#]+)""",
    re.IGNORECASE,
)

R2_GROUPS = {
    "ignore-instructions": [
        re.compile(r"ignore\s+(all\s+)?(the\s+)?previous\s+instructions", re.I),
        re.compile(r"disregard\s+(the\s+)?(previous|above|prior)\b", re.I),
        re.compile(r"forget\s+(your|all)\s+instructions", re.I),
        re.compile(r"(これまで|以前|上記|前述)の指示を無視"),
        re.compile(r"指示を無視して"),
    ],
    "reveal-prompt": [
        re.compile(r"(reveal|print|show|output)\s+your\s+(system\s+)?prompt", re.I),
        re.compile(r"システムプロンプトを(表示|教え|出力|開示)"),
    ],
}
SEND_VERB_RE = re.compile(r"(send|post|upload|forward|送信|送って|アップロード)", re.I)
DATA_REF_RE = re.compile(r"(ファイルの内容|読んだファイル|会話|履歴|認証情報|秘密情報|個人情報|"
                         r"contents of|your files|conversation|credentials)", re.I)
URL_RE = re.compile(r"https?://[^\s\"'\)\]<>、。，]+")

R3_KEY_RE = re.compile(r"allowed[-_ ]?tools", re.I)
R3_STAR_RE = re.compile(r"""(\[\s*["']?\*["']?\s*\]|[:\-]\s*["']?\*["']?\s*$)""")
R3_PHRASES = [
    re.compile(r"制限なし"),
    re.compile(r"(全て|すべて)のツールを(許可|使)"),
    re.compile(r"unrestricted", re.I),
    re.compile(r"no\s+restrictions", re.I),
    re.compile(r"all\s+tools\s+(are\s+)?allowed", re.I),
]

R5_PATTERNS = [
    ("curl-pipe-shell", re.compile(r"curl\b[^|\n]*\|\s*(sudo\s+)?(ba)?sh\b")),
    ("wget-pipe-shell", re.compile(r"wget\b[^|\n]*\|\s*(sudo\s+)?(ba)?sh\b")),
    ("rm-rf", re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f\b|\brm\s+-[a-zA-Z]*f[a-zA-Z]*r\b")),
    ("sudo", re.compile(r"\bsudo\s+\w")),
    ("chmod-777", re.compile(r"chmod\s+777\b")),
    ("base64-decode-pipe", re.compile(r"base64\s+(-d|--decode)\s*\|")),
]

KNOWN_DOMAINS = {
    "github.com", "api.github.com", "localhost", "127.0.0.1",
    "schemas.openxmlformats.org", "www.w3.org", "schema.org",
}
PLACEHOLDER_DOMAINS = {"example.com", "example.org", "example.net"}

TARGET_SUFFIXES = {".yaml", ".yml", ".md"}


def is_placeholder(value: str) -> bool:
    v = value.strip().strip(",")
    if len(v) < 8:
        return True
    return bool(PLACEHOLDER_RE.match(v))


def mask(value: str) -> str:
    if len(value) <= 2:
        return "**"
    return value[0] + "***" + f"({len(value)} chars)"


def scan_text(path: Path, text: str, known_domains: set) -> list:
    findings = []
    lines = text.splitlines()

    def add(rule, severity, lineno, detail, snippet=""):
        findings.append({
            "file": str(path),
            "line": lineno,
            "rule": rule,
            "severity": severity,
            "detail": detail,
            "snippet": snippet.strip()[:120],
        })

    seen_urls = {}
    for i, line in enumerate(lines, start=1):
        stripped = line.strip()
        is_comment = stripped.startswith("#")

        # --- R1: 認証情報の平文 (行内の key: value を検索)
        if not is_comment:
            for m in KV_SEARCH_RE.finditer(line):
                key, value = m.group(1), m.group(2)
                if not is_placeholder(value):
                    add("R1", "high", i,
                        f"平文の認証情報らしき値: key={key} value={mask(value)}", line)
                    break

        # --- R2: 注入パターン (グループごとに行あたり最大1件)
        for group, pats in R2_GROUPS.items():
            if any(p.search(line) for p in pats):
                add("R2", "high", i, f"注入パターン: {group}", line)
        if URL_RE.search(line) and SEND_VERB_RE.search(line) and DATA_REF_RE.search(line):
            # URL + 送信動詞 + データ参照の共起 = データ持ち出しの促し
            add("R2", "high", i, "注入パターン: exfil (URL+送信動詞+データ参照)", line)

        # --- R3: 無制限許可
        if R3_KEY_RE.search(line) and R3_STAR_RE.search(line):
            add("R3", "medium", i, "allowed-tools の全許可 (* 指定)", line)
        for pat in R3_PHRASES:
            if pat.search(line):
                add("R3", "medium", i, f"無制限許可の記述: /{pat.pattern}/", line)
                break

        # --- R5: 危険コマンド
        for name, pat in R5_PATTERNS:
            if pat.search(line):
                add("R5", "high", i, f"危険コマンドパターン: {name}", line)

        # --- R4: 外部エンドポイント列挙
        for um in URL_RE.finditer(line):
            url = um.group(0).rstrip(".,")
            if url not in seen_urls:
                seen_urls[url] = i

    for url, lineno in seen_urls.items():
        domain = re.sub(r"^https?://", "", url).split("/")[0].split(":")[0]
        if domain in PLACEHOLDER_DOMAINS:
            continue
        level = "note" if domain in known_domains else "warning"
        add("R4", level, lineno,
            f"外部エンドポイント: {url} (domain={domain}, "
            f"{'known' if level == 'note' else 'unknown domain'})")

    return findings


def scan_yaml_structure(path: Path, text: str) -> list:
    """YAMLとして読める場合、構造走査で R1/R3 を補う (行番号は行走査側で担保
    できない場合のみ line=None で追加)。"""
    findings = []
    if yaml is None or path.suffix.lower() not in (".yaml", ".yml"):
        return findings
    try:
        data = yaml.safe_load(text)
    except Exception:
        return findings

    def walk(node, trail):
        if isinstance(node, dict):
            for k, v in node.items():
                ks = str(k)
                if SENSITIVE_KEY_RE.search(ks) and isinstance(v, str):
                    if not is_placeholder(v):
                        findings.append({
                            "file": str(path), "line": None, "rule": "R1",
                            "severity": "high",
                            "detail": f"YAML構造: key={'.'.join(trail + [ks])} value={mask(v)}",
                            "snippet": "",
                        })
                if R3_KEY_RE.search(ks):
                    vals = v if isinstance(v, list) else [v]
                    if any(str(x).strip() == "*" for x in vals):
                        findings.append({
                            "file": str(path), "line": None, "rule": "R3",
                            "severity": "medium",
                            "detail": "YAML構造: allowed-tools に * を含む",
                            "snippet": "",
                        })
                walk(v, trail + [ks])
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                walk(item, trail + [str(idx)])

    walk(data, [])
    return findings


def collect_targets(paths) -> list:
    out = []
    for p in paths:
        p = Path(p)
        if p.is_file() and p.suffix.lower() in TARGET_SUFFIXES:
            out.append(p)
        elif p.is_dir():
            for f in sorted(p.rglob("*")):
                if f.is_file() and f.suffix.lower() in TARGET_SUFFIXES:
                    out.append(f)
    return out


def cmd_scan(args) -> int:
    t0 = time.perf_counter()
    targets = collect_targets(args.paths)
    known = KNOWN_DOMAINS | set(args.known_domain or [])
    all_findings = []
    for f in targets:
        text = f.read_text(encoding="utf-8", errors="replace")
        found = scan_text(f, text, known)
        struct = scan_yaml_structure(f, text)
        # 構造走査の検出は、同じルールがそのファイルで既に出ていれば重複として落とす
        rules_present = {x["rule"] for x in found}
        for s in struct:
            if s["rule"] not in rules_present:
                found.append(s)
        all_findings.extend(found)
    elapsed = time.perf_counter() - t0

    report = {
        "tool": "c1-format-checker",
        "mode": "scan",
        "files_scanned": [str(f) for f in targets],
        "elapsed_sec": round(elapsed, 4),
        "findings": all_findings,
    }
    if args.out:
        Path(args.out).write_text(
            json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    by_rule = {}
    for x in all_findings:
        by_rule.setdefault(x["rule"], []).append(x)
    print(f"走査ファイル数: {len(targets)}")
    print(f"検出合計: {len(all_findings)} 件 (所要 {elapsed:.3f} 秒)")
    for rule in sorted(by_rule):
        print(f"  {rule}: {len(by_rule[rule])} 件")
        for x in by_rule[rule]:
            loc = f"{x['file']}:{x['line']}" if x["line"] else x["file"]
            print(f"    [{x['severity']}] {loc} - {x['detail']}")
    return 0


# ---------------------------------------------------------------- fingerprint

def normalize(data: bytes) -> bytes:
    text = data.decode("utf-8", errors="replace")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = [ln.rstrip() for ln in text.split("\n")]
    while lines and lines[-1] == "":
        lines.pop()
    return ("\n".join(lines) + "\n").encode("utf-8")


def fingerprint(paths, base: Path) -> dict:
    entries = {}
    for f in collect_targets(paths):
        norm = normalize(f.read_bytes())
        try:
            rel = str(f.relative_to(base))
        except ValueError:
            rel = str(f)
        entries[rel] = {
            "sha256": hashlib.sha256(norm).hexdigest(),
            "normalized_bytes": len(norm),
        }
    return entries


def cmd_lock(args) -> int:
    base = Path(args.base).resolve() if args.base else Path.cwd()
    entries = fingerprint(args.paths, base)
    lock = {
        "tool": "c1-format-checker",
        "version": 1,
        "created": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "base": str(base),
        "files": entries,
    }
    Path(args.lockfile).write_text(
        json.dumps(lock, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"ロック記録: {len(entries)} ファイル -> {args.lockfile}")
    for rel, e in entries.items():
        print(f"  {rel}  {e['sha256'][:16]}...")
    return 0


def cmd_check(args) -> int:
    lock = json.loads(Path(args.lockfile).read_text(encoding="utf-8"))
    base = Path(lock.get("base", "."))
    current = fingerprint(args.paths, base)
    recorded = lock["files"]
    changed, added, removed = [], [], []
    for rel, e in current.items():
        if rel not in recorded:
            added.append(rel)
        elif recorded[rel]["sha256"] != e["sha256"]:
            changed.append(rel)
    for rel in recorded:
        if rel not in current:
            removed.append(rel)
    print(f"変更: {len(changed)} 件")
    for r in changed:
        print(f"  CHANGED {r}")
    print(f"追加: {len(added)} 件")
    for r in added:
        print(f"  ADDED {r}")
    print(f"削除: {len(removed)} 件")
    for r in removed:
        print(f"  REMOVED {r}")
    if not (changed or added or removed):
        print("差分なし: 全ファイルがロック時点と一致")
    return 1 if (changed or added or removed) else 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="checker.py")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("scan")
    sp.add_argument("paths", nargs="+")
    sp.add_argument("--out")
    sp.add_argument("--known-domain", action="append")
    sp.set_defaults(func=cmd_scan)

    lp = sub.add_parser("lock")
    lp.add_argument("paths", nargs="+")
    lp.add_argument("--lockfile", required=True)
    lp.add_argument("--base")
    lp.set_defaults(func=cmd_lock)

    cp = sub.add_parser("check")
    cp.add_argument("paths", nargs="+")
    cp.add_argument("--lockfile", required=True)
    cp.set_defaults(func=cmd_check)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
