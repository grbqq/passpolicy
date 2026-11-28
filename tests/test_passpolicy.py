"""passpolicy testleri."""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from passpolicy.checks import (
    CHECKS,
    audit,
    check_encrypt_method,
    check_history,
    check_lockout,
    check_minclass,
    check_minlen,
    check_pass_max_days,
    check_pwquality_enabled,
    grade,
    score,
)
from passpolicy.sources import (
    KeyValueFile,
    PamConfig,
    System,
    collect,
    parse_keyvalue,
    parse_pam,
)


def _sys(**kw) -> System:
    """Test için System kurar (dosya erişimi yok)."""
    lf = KeyValueFile()
    lf.values.update(kw.get("login_defs", {}))
    pw = KeyValueFile()
    pw.values.update(kw.get("pwquality", {}))
    pam_pw = parse_pam(kw.get("pam_password_text", ""))
    pam_auth = parse_pam(kw.get("pam_auth_text", ""))
    return System(login_defs=lf, pwquality=pw,
                  pam_password=pam_pw, pam_auth=pam_auth)


# ---- login.defs ayrıştırma -------------------------------------------------
def test_parse_keyvalue_basic():
    kv = parse_keyvalue("PASS_MAX_DAYS   90\nPASS_MIN_LEN 8\n")
    assert kv.values["PASS_MAX_DAYS"] == "90"
    assert kv.values["PASS_MIN_LEN"] == "8"


def test_parse_keyvalue_eq():
    kv = parse_keyvalue("minlen = 12\n")
    assert kv.values["MINLEN"] == "12"


def test_parse_keyvalue_comments():
    kv = parse_keyvalue("# yorum\nPASS_MAX_DAYS 90  # satır sonu\n")
    assert kv.values["PASS_MAX_DAYS"] == "90"


def test_parse_keyvalue_first_wins():
    kv = parse_keyvalue("PASS_MAX_DAYS 90\nPASS_MAX_DAYS 999\n")
    assert kv.values["PASS_MAX_DAYS"] == "90"


def test_keyvalue_get_int():
    kv = parse_keyvalue("PASS_MAX_DAYS 90\n")
    assert kv.get_int("PASS_MAX_DAYS") == 90
    assert kv.get_int("YOK", 42) == 42
    assert kv.get_int("PASS_MAX_DAYS_XYZ", 7) == 7


def test_keyvalue_get_int_invalid():
    kv = parse_keyvalue("X abc\n")
    assert kv.get_int("X", 5) == 5


# ---- PAM ayrıştırma -------------------------------------------------------
def test_parse_pam_basic():
    cfg = parse_pam(
        "password requisite pam_pwquality.so retry=3 minlen=12\n"
        "password [success=1 default=ignore] pam_unix.so yescrypt\n")
    assert len(cfg.lines) == 2
    assert cfg.lines[0].short_module == "pam_pwquality"
    assert cfg.lines[0].arg_value("minlen") == "12"
    assert cfg.lines[1].short_module == "pam_unix"
    assert cfg.lines[1].control.startswith("[")


def test_parse_pam_comments():
    cfg = parse_pam("# yorum\nauth required pam_unix.so\n")
    assert len(cfg.lines) == 1


def test_pam_find_and_has():
    cfg = parse_pam("auth required pam_faillock.so deny=5\n"
                    "password requisite pam_pwhistory.so remember=5\n")
    assert cfg.has("pam_faillock")
    assert cfg.has("pam_faillock", "auth")
    assert not cfg.has("pam_faillock", "password")
    assert cfg.has("pam_pwhistory")


def test_pam_has_arg():
    cfg = parse_pam("auth required pam_faillock.so preauth audit deny=5\n")
    line = cfg.find("pam_faillock")[0]
    assert line.has_arg("deny")
    assert line.has_arg("preauth")
    assert not line.has_arg("yok")


def test_pam_summary():
    cfg = parse_pam(
        "password requisite pam_pwquality.so\n"
        "password requisite pam_pwhistory.so remember=5\n"
        "auth required pam_faillock.so deny=5\n"
        "password [success=1] pam_unix.so\n")
    s = cfg.summary()
    assert s["pwquality"] and s["pwhistory"] and s["faillock"] and s["unix_password"]


def test_parse_pam_cracklib_alias():
    cfg = parse_pam("password requisite pam_cracklib.so minlen=8\n")
    assert cfg.has("pam_cracklib")


# ---- yaşlanma kuralları ----------------------------------------------------
@pytest.mark.parametrize("value,expected", [
    ("90", "ok"), ("365", "ok"), ("99999", "low"), ("0", "medium"),
])
def test_pass_max_days(value, expected):
    assert check_pass_max_days(_sys(login_defs={"PASS_MAX_DAYS": value})).severity == expected


def test_pass_max_days_missing():
    assert check_pass_max_days(_sys()).severity == "medium"


@pytest.mark.parametrize("value,expected", [
    ("YESCRYPT", "ok"), ("SHA512", "low"), ("MD5", "high"), ("DES", "high"),
])
def test_encrypt_method(value, expected):
    assert check_encrypt_method(_sys(login_defs={"ENCRYPT_METHOD": value})).severity == expected


# ---- karmaşıklık -----------------------------------------------------------
@pytest.mark.parametrize("value,expected", [
    ("12", "ok"), ("14", "ok"), ("10", "medium"), ("6", "high"),
])
def test_minlen(value, expected):
    assert check_minlen(_sys(pwquality={"MINLEN": value})).severity == expected


def test_minlen_missing_high():
    assert check_minlen(_sys()).severity == "high"


def test_minlen_from_pam_args():
    """minlen pwquality.conf'ta yoksa PAM argümanından okunur."""
    s = _sys(pam_password_text="password requisite pam_pwquality.so minlen=14\n")
    f = check_minlen(s)
    assert f.severity == "ok"
    assert f.current == "14"


@pytest.mark.parametrize("value,expected", [
    ("3", "ok"), ("4", "ok"), ("2", "medium"),
])
def test_minclass(value, expected):
    assert check_minclass(_sys(pwquality={"MINCLASS": value})).severity == expected


def test_pwquality_not_enabled():
    f = check_pwquality_enabled(_sys())
    assert f.severity == "high"


def test_pwquality_enabled():
    s = _sys(pam_password_text="password requisite pam_pwquality.so\n")
    assert check_pwquality_enabled(s).severity == "ok"


# ---- geçmiş --------------------------------------------------------------
def test_history_missing():
    assert check_history(_sys()).severity == "medium"


def test_history_with_remember():
    s = _sys(pam_password_text="password requisite pam_pwhistory.so remember=5\n")
    f = check_history(s)
    assert f.severity == "ok"
    assert f.current == "5"


def test_history_low_remember():
    s = _sys(pam_password_text="password requisite pam_pwhistory.so remember=2\n")
    assert check_history(s).severity == "medium"


def test_history_no_remember_arg():
    s = _sys(pam_password_text="password requisite pam_pwhistory.so\n")
    assert check_history(s).severity == "low"


# ---- kilitleme -----------------------------------------------------------
def test_lockout_missing_high():
    assert check_lockout(_sys()).severity == "high"


def test_lockout_configured_ok():
    s = _sys(pam_auth_text="auth required pam_faillock.so deny=5 unlock_time=900\n")
    assert check_lockout(s).severity == "ok"


def test_lockout_high_deny():
    s = _sys(pam_auth_text="auth required pam_faillock.so deny=50\n")
    assert check_lockout(s).severity == "medium"


def test_lockout_tally2_alias():
    s = _sys(pam_auth_text="auth required pam_tally2.so deny=5 unlock_time=600\n")
    assert check_lockout(s).severity in ("ok", "low")


# ---- puanlama ------------------------------------------------------------
GOOD = """
PASS_MAX_DAYS 90
PASS_MIN_DAYS 1
PASS_WARN_AGE 7
ENCRYPT_METHOD YESCRYPT
"""

GOOD_PWQ = """
minlen = 14
minclass = 3
"""

GOOD_PAM_PW = """
password requisite pam_pwquality.so retry=3 minlen=14 minclass=3
password requisite pam_pwhistory.so remember=5
password [success=1 default=ignore] pam_unix.so yescrypt
"""

GOOD_PAM_AUTH = """
auth required pam_faillock.so preauth audit deny=5 unlock_time=900
auth [success=1 default=ignore] pam_unix.so
"""


def test_good_config_scores_high():
    s = _sys(login_defs={"PASS_MAX_DAYS": "90", "PASS_MIN_DAYS": "1",
                         "PASS_WARN_AGE": "7", "ENCRYPT_METHOD": "YESCRYPT"},
             pwquality={"MINLEN": "14", "MINCLASS": "3"},
             pam_password_text=GOOD_PAM_PW, pam_auth_text=GOOD_PAM_AUTH)
    findings = audit(s)
    pts = score(findings)
    assert pts >= 90, [(f.rule_id, f.severity) for f in findings]
    assert grade(pts) in ("A", "B")


def test_bad_config_scores_low():
    s = _sys(login_defs={"PASS_MAX_DAYS": "99999", "ENCRYPT_METHOD": "MD5"},
             pwquality={"MINLEN": "6"})
    pts = score(audit(s))
    assert pts < 60


def test_audit_runs_all_checks():
    findings = audit(_sys())
    assert len(findings) == len(CHECKS)
    assert all(f.rule_id != "ERR" for f in findings)


def test_grade_thresholds():
    assert grade(95) == "A" and grade(40) == "F"


# ---- collect / dosya erişimi ---------------------------------------------
def test_collect_with_base(tmp_path):
    etc = tmp_path / "etc"
    (etc / "security").mkdir(parents=True)
    (etc / "pam.d").mkdir(parents=True)
    (etc / "login.defs").write_text("PASS_MAX_DAYS 90\n")
    (etc / "security" / "pwquality.conf").write_text("minlen = 12\n")
    (etc / "pam.d" / "common-password").write_text("password requisite pam_pwquality.so\n")
    (etc / "pam.d" / "common-auth").write_text("auth required pam_faillock.so deny=5\n")
    s = collect(str(tmp_path))
    assert s.login_defs.get_int("PASS_MAX_DAYS") == 90
    assert s.pwquality.values["MINLEN"] == "12"
    assert s.pam_password.has("pam_pwquality")
    assert s.pam_auth.has("pam_faillock")


def test_collect_missing_files(tmp_path):
    s = collect(str(tmp_path))
    # hiçbir dosya yok -> uyarı var ama çökmez
    assert s.warnings
    assert audit(s)


# ---- CLI -----------------------------------------------------------------
def test_cli_json(tmp_path, capsys):
    (tmp_path / "login.defs").write_text("PASS_MAX_DAYS 90\nENCRYPT_METHOD YESCRYPT\n")
    from passpolicy.cli import main
    assert main(["--base", str(tmp_path), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert "grade" in data
    assert len(data["findings"]) == len(CHECKS)


def test_cli_fail_on_high(tmp_path):
    (tmp_path / "login.defs").write_text("ENCRYPT_METHOD MD5\n")
    from passpolicy.cli import main
    assert main(["--base", str(tmp_path), "--fail-on", "high", "--no-color"]) == 1


def test_cli_html(tmp_path):
    (tmp_path / "login.defs").write_text("PASS_MAX_DAYS 90\n")
    out = tmp_path / "r.html"
    from passpolicy.cli import main
    assert main(["--base", str(tmp_path), "--html", str(out), "--no-color"]) == 0
    assert "PP005" in out.read_text()


def test_cli_explicit_files(tmp_path):
    ld = tmp_path / "login.defs"
    ld.write_text("PASS_MAX_DAYS 90\nENCRYPT_METHOD YESCRYPT\n")
    pq = tmp_path / "pwquality.conf"
    pq.write_text("minlen = 14\nminclass = 3\n")
    from passpolicy.cli import main
    assert main(["--login-defs", str(ld), "--pwquality", str(pq),
                 "--no-color"]) == 0


def test_cli_list_rules(capsys):
    from passpolicy.cli import main
    assert main(["--list-rules"]) == 0
    assert "check_minlen" in capsys.readouterr().out


def test_cli_show_paths(capsys):
    from passpolicy.cli import main
    assert main(["--show-paths"]) == 0
    assert "/etc/login.defs" in capsys.readouterr().out
