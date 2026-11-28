"""Yapılandırma okuyucuları: login.defs, pwquality.conf, PAM."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple


# ---------------------------------------------------------------------------
# login.defs
# ---------------------------------------------------------------------------
@dataclass
class KeyValueFile:
    """Anahtar-değer dosyası (login.defs, pwquality.conf)."""

    path: str = ""
    values: Dict[str, str] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)

    def get_int(self, key: str, default: Optional[int] = None) -> Optional[int]:
        raw = self.values.get(key.upper()) or self.values.get(key)
        if raw is None:
            return default
        try:
            return int(str(raw).strip())
        except (TypeError, ValueError):
            return default


def parse_keyvalue(text: str, path: str = "<metin>") -> KeyValueFile:
    """`ANAHTAR  değer` veya `anahtar = değer` satırlarını okur."""
    out = KeyValueFile(path=path)
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if "=" in line:
            key, value = line.split("=", 1)
        else:
            parts = line.split(None, 1)
            key = parts[0]
            value = parts[1] if len(parts) > 1 else ""
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if not key:
            continue
        # ilk tanım kazanır (sistem semantiği)
        out.values.setdefault(key.upper(), value)
    return out


def read_keyvalue(path: str) -> KeyValueFile:
    try:
        text = open(path, "r", encoding="utf-8", errors="replace").read()
    except OSError as exc:
        out = KeyValueFile(path=path)
        out.warnings.append(f"okunamadı: {exc}")
        return out
    return parse_keyvalue(text, path)


# ---------------------------------------------------------------------------
# PAM
# ---------------------------------------------------------------------------
@dataclass
class PamLine:
    """Tek bir PAM kuralı."""

    module_type: str       # auth / password / account / session
    control: str           # required / requisite / sufficient / [success=…]
    module: str            # pam_pwquality.so
    args: List[str] = field(default_factory=list)
    line: int = 0
    path: str = ""

    @property
    def short_module(self) -> str:
        return self.module.split("/")[-1].replace(".so", "")

    def has_arg(self, name: str) -> bool:
        n = name.lower()
        return any(a.lower() == n or a.lower().startswith(n + "=") for a in self.args)

    def arg_value(self, name: str) -> Optional[str]:
        n = name.lower()
        for a in self.args:
            if a.lower().startswith(n + "="):
                return a.split("=", 1)[1]
        return None

    def to_dict(self) -> dict:
        return {"type": self.module_type, "control": self.control,
                "module": self.module, "args": self.args,
                "line": self.line, "path": self.path}


@dataclass
class PamConfig:
    lines: List[PamLine] = field(default_factory=list)
    files_read: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    def find(self, module_name: str, module_type: Optional[str] = None) -> List[PamLine]:
        target = module_name.replace(".so", "").lower()
        out = []
        for line in self.lines:
            if line.short_module.lower() != target:
                continue
            if module_type and line.module_type.lower() != module_type.lower():
                continue
            out.append(line)
        return out

    def has(self, module_name: str, module_type: Optional[str] = None) -> bool:
        return bool(self.find(module_name, module_type))

    def summary(self) -> Dict[str, bool]:
        return {
            "pwquality": self.has("pam_pwquality") or self.has("pam_cracklib"),
            "pwhistory": self.has("pam_pwhistory"),
            "faillock": self.has("pam_faillock") or self.has("pam_tally2"),
            "unix_password": self.has("pam_unix", "password"),
        }


PAM_CONTROL_RE = re.compile(r"^(\w+|\[[^\]]+\])$")


def parse_pam(text: str, path: str = "<metin>") -> PamConfig:
    """PAM yapılandırmasını ayrıştırır."""
    cfg = PamConfig()
    cfg.files_read.append(path)
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        # @include ortak dosyaları (biz yalnızca bilgi olarak saklayalım)
        if line.startswith("@"):
            cfg.warnings.append(f"{path}:{lineno}: özel satır: {line}")
            continue
        parts = line.split()
        if len(parts) < 3:
            continue
        mtype, control = parts[0], parts[1]
        # [success=1 default=ignore] gibi köşeli parantezli kontrol
        rest_index = 2
        if control.startswith("["):
            # köşeli parantezli kontrol boşluk içerebilir
            joined = " ".join(parts[1:])
            m = re.match(r"(\[[^\]]+\])\s+(\S+)\s*(.*)", joined)
            if not m:
                continue
            control, module, argstr = m.group(1), m.group(2), m.group(3)
        else:
            module = parts[2]
            argstr = " ".join(parts[3:])
        cfg.lines.append(PamLine(
            module_type=mtype, control=control, module=module,
            args=argstr.split() if argstr else [], line=lineno, path=path,
        ))
    return cfg


def read_pam(path: str) -> PamConfig:
    try:
        text = open(path, "r", encoding="utf-8", errors="replace").read()
    except OSError as exc:
        cfg = PamConfig()
        cfg.files_read.append(path)
        cfg.warnings.append(f"okunamadı: {exc}")
        return cfg
    return parse_pam(text, path)


# ---------------------------------------------------------------------------
# hepsini bir arada
# ---------------------------------------------------------------------------
DEFAULT_PATHS = {
    "login_defs": "/etc/login.defs",
    "pwquality": "/etc/security/pwquality.conf",
    "pam_password": "/etc/pam.d/common-password",
    "pam_auth": "/etc/pam.d/common-auth",
    "pam_password_rh": "/etc/pam.d/system-auth",
    "pam_auth_rh": "/etc/pam.d/password-auth",
}


@dataclass
class System:
    """Toplanan yapılandırma."""

    login_defs: KeyValueFile = field(default_factory=KeyValueFile)
    pwquality: KeyValueFile = field(default_factory=KeyValueFile)
    pam_password: PamConfig = field(default_factory=PamConfig)
    pam_auth: PamConfig = field(default_factory=PamConfig)
    warnings: List[str] = field(default_factory=list)

    @property
    def files_read(self) -> List[str]:
        out = []
        if self.login_defs.path:
            out.append(self.login_defs.path)
        if self.pwquality.path:
            out.append(self.pwquality.path)
        out.extend(self.pam_password.files_read)
        out.extend(self.pam_auth.files_read)
        return out


def collect(base: Optional[str] = None) -> System:
    """Sistem yapılandırmasını toplar.

    base verilirse (test/göç için) yollar onun altında aranır.
    """

    def path_for(key: str) -> str:
        p = DEFAULT_PATHS[key]
        if base:
            return os.path.join(base, p.lstrip("/"))
        return p

    syscfg = System()
    syscfg.login_defs = read_keyvalue(path_for("login_defs"))
    syscfg.pwquality = read_keyvalue(path_for("pwquality"))

    # password: common-password ya da system-auth
    pw_path = path_for("pam_password")
    if not os.path.exists(pw_path):
        pw_path = path_for("pam_password_rh")
    syscfg.pam_password = read_pam(pw_path)

    auth_path = path_for("pam_auth")
    if not os.path.exists(auth_path):
        auth_path = path_for("pam_auth_rh")
    syscfg.pam_auth = read_pam(auth_path)

    for w in (syscfg.login_defs.warnings + syscfg.pwquality.warnings
              + syscfg.pam_password.warnings + syscfg.pam_auth.warnings):
        syscfg.warnings.append(w)
    return syscfg
