"""Parola politikası denetim kuralları."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, List, Optional, Sequence

from .sources import System

#: NIST SP 800-63B ve CIS Benchmark önerileri
REC_MAX_DAYS = 365     # NIST: süreli değişim zorunlu değil; CIS: ≤365
REC_MIN_DAYS = 1
REC_MIN_LEN = 12
REC_HISTORY = 5
REC_RETRY = 3
REC_LOCKOUT_ATTEMPTS = 5
REC_LOCKOUT_TIME = 900   # 15 dakika


@dataclass
class Finding:
    rule_id: str
    severity: str
    area: str            # aging / complexity / history / lockout / pam
    key: str
    current: str
    message: str
    fix: str

    def to_dict(self) -> dict:
        return {"rule": self.rule_id, "severity": self.severity, "area": self.area,
                "key": self.key, "current": self.current,
                "message": self.message, "fix": self.fix}


SEV_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0, "ok": 0}


def _iv(syscfg: System, key: str) -> Optional[int]:
    return syscfg.login_defs.get_int(key)


# ---------------------------------------------------------------------------
# yaşlanma (login.defs)
# ---------------------------------------------------------------------------
def check_pass_max_days(s: System) -> Finding:
    v = _iv(s, "PASS_MAX_DAYS")
    if v is None:
        return Finding("PP001", "medium", "aging", "PASS_MAX_DAYS", "(yok)",
                       "Parola yaşı üst sınırı tanımlı değil; parolalar süresiz "
                       "kullanılabilir.",
                       f"PASS_MAX_DAYS {REC_MAX_DAYS}  (veya NIST: yaş sınırı "
                       f"koymayın ama ihlal kontrolü yapın)")
    if v <= 0:
        return Finding("PP001", "medium", "aging", "PASS_MAX_DAYS", str(v),
                       "Sınırsız parola yaşı (0 veya negatif).",
                       f"PASS_MAX_DAYS {REC_MAX_DAYS}")
    if v > REC_MAX_DAYS:
        return Finding("PP001", "low", "aging", "PASS_MAX_DAYS", str(v),
                       f"Parola yaşı {v} gün — çok uzun.",
                       f"PASS_MAX_DAYS {REC_MAX_DAYS}")
    return Finding("PP001", "ok", "aging", "PASS_MAX_DAYS", str(v),
                   "Parola yaşı sınırı makul.", "")


def check_pass_min_days(s: System) -> Finding:
    v = _iv(s, "PASS_MIN_DAYS")
    if v is None:
        return Finding("PP002", "low", "aging", "PASS_MIN_DAYS", "(yok)",
                       "Minimum parola yaşı tanımlı değil; kullanıcı parolayı "
                       "hemen eski haline döndürebilir.",
                       f"PASS_MIN_DAYS {REC_MIN_DAYS}")
    if v < REC_MIN_DAYS:
        return Finding("PP002", "low", "aging", "PASS_MIN_DAYS", str(v),
                       f"PASS_MIN_DAYS={v} — parola geçmişini atlatmayı kolaylaştırır.",
                       f"PASS_MIN_DAYS {REC_MIN_DAYS}")
    return Finding("PP002", "ok", "aging", "PASS_MIN_DAYS", str(v),
                   "Minimum parola yaşı tanımlı.", "")


def check_pass_warn_age(s: System) -> Finding:
    v = _iv(s, "PASS_WARN_AGE")
    if v is None or v <= 0:
        return Finding("PP003", "low", "aging", "PASS_WARN_AGE", str(v or "(yok)"),
                       "Parola değişim uyarısı tanımlı değil; kullanıcı süre "
                       "dolunca habersiz kalır.",
                       "PASS_WARN_AGE 7")
    return Finding("PP003", "ok", "aging", "PASS_WARN_AGE", str(v),
                   "Değişim uyarısı tanımlı.", "")


def check_encrypt_method(s: System) -> Finding:
    raw = s.login_defs.values.get("ENCRYPT_METHOD", "").upper()
    weak = {"DES", "MD5", "SHA256"}
    if not raw:
        return Finding("PP004", "low", "aging", "ENCRYPT_METHOD", "(yok)",
                       "Parola hash algoritması belirtilmemiş (varsayılan "
                       "SHA512 olabilir ama açık olmak daha iyi).",
                       "ENCRYPT_METHOD YESCRYPT  (veya SHA512)")
    if raw in weak or "DES" in raw or "MD5" in raw:
        return Finding("PP004", "high", "aging", "ENCRYPT_METHOD", raw,
                       f"Zayıf hash algoritması: {raw}. Hızlı hash'ler "
                       f"offline kırılabilir.",
                       "ENCRYPT_METHOD YESCRYPT")
    if raw in ("SHA512",):
        return Finding("PP004", "low", "aging", "ENCRYPT_METHOD", raw,
                       "SHA512 kabul edilebilir; YESCRYPT daha güçlü.",
                       "ENCRYPT_METHOD YESCRYPT")
    return Finding("PP004", "ok", "aging", "ENCRYPT_METHOD", raw,
                   "Güçlü hash algoritması.", "")


# ---------------------------------------------------------------------------
# karmaşıklık (pwquality.conf veya PAM args)
# ---------------------------------------------------------------------------
def _pwquality_value(s: System, key: str, pam_arg: Optional[str] = None) -> Optional[str]:
    """Değeri pwquality.conf'tan, yoksa PAM argümanından okur."""
    v = s.pwquality.values.get(key.upper())
    if v is not None:
        return v
    if pam_arg:
        for line in s.pam_password.find("pam_pwquality"):
            val = line.arg_value(pam_arg)
            if val is not None:
                return val
    return None


def check_minlen(s: System) -> Finding:
    raw = _pwquality_value(s, "minlen", "minlen")
    if raw is None:
        return Finding("PP005", "high", "complexity", "minlen", "(yok)",
                       "Minimum parola uzunluğu tanımlı değil. Parola "
                       "karmaşıklığı denetlenmiyor.",
                       f"minlen = {REC_MIN_LEN}  (pwquality.conf)")
    try:
        n = int(raw)
    except ValueError:
        return Finding("PP005", "low", "complexity", "minlen", raw,
                       "Sayısal olmayan değer.", f"minlen = {REC_MIN_LEN}")
    if n < REC_MIN_LEN:
        return Finding("PP005", "high" if n < 8 else "medium", "complexity",
                       "minlen", str(n),
                       f"Minimum uzunluk {n} — {REC_MIN_LEN} önerilir.",
                       f"minlen = {REC_MIN_LEN}")
    return Finding("PP005", "ok", "complexity", "minlen", str(n),
                   "Minimum uzunluk yeterli.", "")


def check_minclass(s: System) -> Finding:
    raw = _pwquality_value(s, "minclass", "minclass")
    if raw is None:
        return Finding("PP006", "medium", "complexity", "minclass", "(yok)",
                       "Karakter sınıfı zorunluluğu yok (büyük/küçük/rakam/özel).",
                       "minclass = 3")
    try:
        n = int(raw)
    except ValueError:
        return Finding("PP006", "low", "complexity", "minclass", raw,
                       "Sayısal olmayan değer.", "minclass = 3")
    if n < 3:
        return Finding("PP006", "medium", "complexity", "minclass", str(n),
                       f"Yalnızca {n} karakter sınıfı zorunlu.",
                       "minclass = 3")
    return Finding("PP006", "ok", "complexity", "minclass", str(n),
                   "Karakter sınıfı zorunluluğu tanımlı.", "")


def check_pwquality_enabled(s: System) -> Finding:
    has_pwq = (s.pam_password.has("pam_pwquality")
               or s.pam_password.has("pam_cracklib"))
    if not has_pwq:
        return Finding("PP007", "high", "pam", "pam_pwquality", "(yok)",
                       "PAM parola kalite modülü yüklü değil — pwquality.conf "
                       "ayarları hiç uygulanmıyor.",
                       "password requisite pam_pwquality.so retry=3")
    mod = "pam_pwquality" if s.pam_password.has("pam_pwquality") else "pam_cracklib"
    return Finding("PP007", "ok", "pam", mod, "yüklü",
                   "Parola kalite modülü etkin.", "")


# ---------------------------------------------------------------------------
# geçmiş
# ---------------------------------------------------------------------------
def check_history(s: System) -> Finding:
    lines = s.pam_password.find("pam_pwhistory")
    if not lines:
        return Finding("PP008", "medium", "history", "pam_pwhistory", "(yok)",
                       "Parola geçmişi tutulmuyor — kullanıcı eski parolasını "
                       "tekrar seçebilir.",
                       f"password requisite pam_pwhistory.so remember={REC_HISTORY}")
    val = None
    for line in lines:
        val = line.arg_value("remember")
        if val:
            break
    if val is None:
        return Finding("PP008", "low", "history", "pam_pwhistory", "arg yok",
                       "pam_pwhistory yüklü ama 'remember=' yok — kaç parola "
                       "hatırlanacağı belirsiz (varsayılan 10).",
                       f"remember={REC_HISTORY}")
    try:
        n = int(val)
    except ValueError:
        n = 0
    if n < 3:
        return Finding("PP008", "medium", "history", "remember", str(n),
                       f"Yalnızca {n} parola hatırlanıyor.",
                       f"remember={REC_HISTORY}")
    return Finding("PP008", "ok", "history", "remember", str(n),
                   "Parola geçmişi tutuluyor.", "")


def check_retry(s: System) -> Finding:
    for line in s.pam_password.find("pam_pwquality"):
        val = line.arg_value("retry")
        if val:
            try:
                n = int(val)
            except ValueError:
                n = 3
            if n > 5:
                return Finding("PP009", "low", "pam", "retry", str(n),
                               f"Deneme sayısı {n} — çok yüksek.",
                               f"retry={REC_RETRY}")
            return Finding("PP009", "ok", "pam", "retry", str(n),
                           "Deneme sayısı makul.", "")
    return Finding("PP009", "low", "pam", "retry", "(yok)",
                   "pwquality 'retry' ayarı yok (varsayılan 3).",
                   f"retry={REC_RETRY}")


# ---------------------------------------------------------------------------
# hesap kilitleme
# ---------------------------------------------------------------------------
def check_lockout(s: System) -> Finding:
    has = s.pam_auth.has("pam_faillock") or s.pam_auth.has("pam_tally2")
    if not has:
        return Finding("PP010", "high", "lockout", "pam_faillock", "(yok)",
                       "Başarısız giriş sonrası hesap kilitleme yok — "
                       "brute-force sınırsız deneyebilir.",
                       "auth required pam_faillock.so preauth audit "
                       "deny=5 unlock_time=900")
    lines = s.pam_auth.find("pam_faillock") or s.pam_auth.find("pam_tally2")
    deny = None
    unlock = None
    for line in lines:
        deny = line.arg_value("deny") or deny
        unlock = line.arg_value("unlock_time") or unlock
    if deny is None:
        return Finding("PP010", "medium", "lockout", "deny", "(yok)",
                       "Kilitleme modülü var ama 'deny=' tanımlı değil.",
                       f"deny={REC_LOCKOUT_ATTEMPTS} unlock_time={REC_LOCKOUT_TIME}")
    try:
        d = int(deny)
    except ValueError:
        d = 0
    if d > 10 or d == 0:
        return Finding("PP010", "medium", "lockout", "deny", str(d),
                       f"Kilitleme eşiği {d} deneme — çok yüksek.",
                       f"deny={REC_LOCKOUT_ATTEMPTS}")
    try:
        u = int(unlock) if unlock else 0
    except ValueError:
        u = 0
    if u == 0 or u > 3600:
        return Finding("PP010", "low", "lockout", "unlock_time", str(u),
                       f"Kilit açılma süresi {u} sn — çok uzun veya sınırsız.",
                       f"unlock_time={REC_LOCKOUT_TIME}")
    return Finding("PP010", "ok", "lockout", "faillock",
                   f"deny={d} unlock={u}", "Hesap kilitleme yapılandırılmış.", "")


# ---------------------------------------------------------------------------
# orkestrasyon
# ---------------------------------------------------------------------------
CHECKS: List[Callable[[System], Finding]] = [
    check_pass_max_days,
    check_pass_min_days,
    check_pass_warn_age,
    check_encrypt_method,
    check_minlen,
    check_minclass,
    check_pwquality_enabled,
    check_history,
    check_retry,
    check_lockout,
]


def audit(s: System) -> List[Finding]:
    out: List[Finding] = []
    for fn in CHECKS:
        try:
            out.append(fn(s))
        except Exception as exc:
            out.append(Finding("ERR", "info", "?", fn.__name__, "",
                               f"kontrol hatası: {exc}", ""))
    return out


def score(findings: Sequence[Finding]) -> int:
    s = 100
    for f in findings:
        if f.severity == "high":
            s -= 18
        elif f.severity == "medium":
            s -= 10
        elif f.severity == "low":
            s -= 4
    return max(0, s)


def grade(points: int) -> str:
    if points >= 90:
        return "A"
    if points >= 80:
        return "B"
    if points >= 70:
        return "C"
    if points >= 60:
        return "D"
    if points >= 50:
        return "E"
    return "F"
