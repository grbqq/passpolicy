"""passpolicy komut satırı.

    passpolicy                                  # sistem yollarını denetle
    passpolicy --base /tmp/testroot             # göç/test için kök dizin
    passpolicy --json
    passpolicy --html rapor.html
    passpolicy --fail-on high                   # CI kapısı
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Dict, List

from .checks import CHECKS, SEV_RANK, Finding, audit, grade, score
from .sources import DEFAULT_PATHS, System, collect, parse_keyvalue, parse_pam

COLORS = {"high": "\033[91m", "medium": "\033[93m", "low": "\033[94m",
          "info": "\033[96m", "ok": "\033[92m"}
RESET = "\033[0m"
GRADE_COLOR = {"A": "\033[92m", "B": "\033[92m", "C": "\033[93m",
               "D": "\033[93m", "E": "\033[91m", "F": "\033[91m"}
AREA_LABEL = {"aging": "yaşlanma", "complexity": "karmaşıklık",
              "history": "geçmiş", "lockout": "kilitleme", "pam": "PAM"}


def _c(text: str, sev: str, on: bool) -> str:
    return f"{COLORS.get(sev, '')}{text}{RESET}" if on else text


def render_console(findings: List[Finding], points: int, *,
                   color: bool = True, show_ok: bool = False) -> str:
    lines: List[str] = []
    g = grade(points)
    gc = GRADE_COLOR.get(g, "") if color else ""
    rst = RESET if color else ""
    lines.append(f"puan: {gc}{g}{rst}  ({points}/100)")
    lines.append("")

    problems = [f for f in findings if SEV_RANK.get(f.severity, 0) > 0]
    oks = [f for f in findings if f.severity == "ok"]

    if not problems:
        lines.append(_c("sorun bulunamadı — parola politikası sağlam görünüyor",
                        "ok", color))
    for f in problems:
        sev = _c(f"[{f.severity.upper():6}]", f.severity, color)
        area = AREA_LABEL.get(f.area, f.area)
        lines.append(f"{sev} {f.rule_id} {f.key} = {f.current}   ({area})")
        lines.append(f"         {f.message}")
        if f.fix:
            lines.append(f"         düzeltme: {f.fix}")
        lines.append("")

    if show_ok and oks:
        lines.append("doğru ayarlar:")
        for f in oks:
            lines.append(f"  [ok] {f.key} = {f.current}")

    by_sev: Dict[str, int] = {}
    for f in problems:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
    parts = [f"{len(problems)} bulgu"]
    for sev in ("high", "medium", "low", "info"):
        if by_sev.get(sev):
            parts.append(f"{by_sev[sev]} {sev}")
    lines.append(" · ".join(parts))
    return "\n".join(lines)


def render_html(findings: List[Finding], points: int, syscfg: System,
                title: str = "Parola politikası denetimi") -> str:
    g = grade(points)
    rows = []
    for f in findings:
        if f.severity == "ok":
            continue
        rows.append(
            f"<tr class='{f.severity}'><td class='mono'>{_esc(f.rule_id)}</td>"
            f"<td>{_esc(AREA_LABEL.get(f.area, f.area))}</td>"
            f"<td class='mono'>{_esc(f.key)}</td>"
            f"<td class='mono small'>{_esc(f.current)}</td>"
            f"<td>{_esc(f.message)}</td>"
            f"<td class='mono small'>{_esc(f.fix)}</td></tr>")
    high = sum(1 for f in findings if f.severity == "high")
    med = sum(1 for f in findings if f.severity == "medium")
    low = sum(1 for f in findings if f.severity == "low")
    return f"""<!DOCTYPE html>
<html lang="tr"><head><meta charset="utf-8"><title>{_esc(title)}</title>
<style>
body{{font:14px/1.55 ui-sans-serif,system-ui,-apple-system,sans-serif;background:#0b0f16;color:#d5dee8;margin:0;padding:28px}}
h1{{font-size:20px;margin:0 0 4px}} .sub{{color:#6b7d92;margin-bottom:20px;font-size:13px}}
.score{{display:flex;align-items:center;gap:18px;margin-bottom:22px}}
.big{{font-size:52px;font-weight:800;line-height:1}}
.bar{{flex:1;height:10px;background:#131b26;border-radius:5px;overflow:hidden;max-width:420px}}
.bar>div{{height:100%;background:linear-gradient(90deg,#ff5c5c,#ffb03a,#36d6b4)}}
.cards{{display:flex;gap:12px;margin-bottom:18px;flex-wrap:wrap}}
.card{{background:#131b26;border:1px solid #20303f;border-radius:10px;padding:10px 16px;min-width:90px}}
.card .k{{color:#6b7d92;font-size:11px;text-transform:uppercase}}
.card .v{{font-size:20px;font-weight:700;color:#fff}}
table{{width:100%;border-collapse:collapse;background:#131b26;border-radius:10px;overflow:hidden;font-size:13px}}
th{{text-align:left;padding:9px 10px;background:#0f1721;color:#6b7d92;font-size:11px;text-transform:uppercase}}
td{{padding:8px 10px;border-top:1px solid #1b2735;vertical-align:top}}
tr.high td:first-child{{border-left:3px solid #ff5c5c;color:#ff5c5c}}
tr.medium td:first-child{{border-left:3px solid #ffb03a;color:#ffb03a}}
tr.low td:first-child{{border-left:3px solid #4da3ff;color:#4da3ff}}
tr.info td:first-child{{border-left:3px solid #4da3ff;color:#4da3ff}}
.mono{{font-family:ui-monospace,Menlo,monospace}} .small{{color:#8fa2b5;font-size:12px}}
</style></head><body>
<h1>{_esc(title)}</h1>
<div class="sub">{_esc(', '.join(syscfg.files_read) or '-')}</div>
<div class="score">
  <div class="big">{g}</div>
  <div><div style="font-size:15px;font-weight:600">{points}/100</div>
  <div class="sub" style="margin:2px 0 6px">{len(CHECKS)} kontrol</div>
  <div class="bar"><div style="width:{points}%"></div></div></div>
</div>
<div class="cards">
<div class="card"><div class="k">yüksek</div><div class="v">{high}</div></div>
<div class="card"><div class="k">orta</div><div class="v">{med}</div></div>
<div class="card"><div class="k">düşük</div><div class="v">{low}</div></div>
</div>
<table><thead><tr><th>kural</th><th>alan</th><th>ayar</th><th>mevcut</th><th>sorun</th><th>düzeltme</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>
</body></html>"""


def _esc(s) -> str:
    return (str(s).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', '&quot;'))


def cmd_audit(args) -> int:
    syscfg = collect(args.base)

    if args.files:
        # dosya modu: --login-defs / --pwquality / --pam-password / --pam-auth
        if args.login_defs:
            syscfg.login_defs = parse_keyvalue(
                Path(args.login_defs).read_text(encoding="utf-8", errors="replace"),
                args.login_defs)
        if args.pwquality:
            syscfg.pwquality = parse_keyvalue(
                Path(args.pwquality).read_text(encoding="utf-8", errors="replace"),
                args.pwquality)
        if args.pam_password:
            syscfg.pam_password = parse_pam(
                Path(args.pam_password).read_text(encoding="utf-8", errors="replace"),
                args.pam_password)
        if args.pam_auth:
            syscfg.pam_auth = parse_pam(
                Path(args.pam_auth).read_text(encoding="utf-8", errors="replace"),
                args.pam_auth)

    findings = audit(syscfg)
    points = score(findings)

    if args.json:
        print(json.dumps({
            "files": syscfg.files_read,
            "score": points,
            "grade": grade(points),
            "findings": [f.to_dict() for f in findings],
            "warnings": syscfg.warnings,
        }, ensure_ascii=False, indent=1))
    else:
        on = sys.stdout.isatty() and not args.no_color
        if syscfg.files_read:
            print(f"okunan dosyalar: {', '.join(syscfg.files_read)}")
        for w in syscfg.warnings:
            print(f"uyarı: {w}")
        print()
        print(render_console(findings, points, color=on, show_ok=args.show_ok))

    if args.html:
        Path(args.html).write_text(render_html(findings, points, syscfg, args.title),
                                   encoding="utf-8")
        print(f"\nHTML rapor: {args.html}", file=sys.stderr)

    if args.fail_on:
        need = SEV_RANK.get(args.fail_on.lower(), 0)
        worst = max((SEV_RANK.get(f.severity, 0) for f in findings), default=0)
        if worst >= need:
            print(f"\nhata: en az bir '{args.fail_on}' bulgu var", file=sys.stderr)
            return 1
    return 0


def cmd_rules(args) -> int:
    print(f"{len(CHECKS)} kontrol:")
    for fn in CHECKS:
        doc = (fn.__doc__ or "").strip().splitlines()
        print(f"  {fn.__name__:<30} {doc[0] if doc else ''}")
    return 0


def cmd_paths(args) -> int:
    print("okunacak dosyalar:")
    for key, path in DEFAULT_PATHS.items():
        exists = "var" if Path(path).exists() else "yok"
        print(f"  {key:<16} {path:<40} [{exists}]")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="passpolicy",
                                description="parola politikası denetçisi")
    p.add_argument("--base", help="kök dizin (göç/test için)")
    p.add_argument("--login-defs")
    p.add_argument("--pwquality")
    p.add_argument("--pam-password")
    p.add_argument("--pam-auth")
    p.add_argument("--json", action="store_true")
    p.add_argument("--html", help="HTML rapor")
    p.add_argument("--title", default="Parola politikası denetimi")
    p.add_argument("--fail-on", choices=("low", "medium", "high"))
    p.add_argument("--show-ok", action="store_true")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--show-paths", action="store_true")
    args = p.parse_args(argv)
    args.files = any([args.login_defs, args.pwquality,
                      args.pam_password, args.pam_auth])
    if args.list_rules:
        return cmd_rules(args)
    if args.show_paths:
        return cmd_paths(args)
    return cmd_audit(args)


if __name__ == "__main__":
    sys.exit(main())
