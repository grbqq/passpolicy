"""passpolicy — parola ve hesap politikası denetçisi (Linux).

Üç kaynağı okur ve tutarlılığını denetler:
  - /etc/login.defs        (yaşlanma: PASS_MAX_DAYS, PASS_MIN_LEN…)
  - /etc/security/pwquality.conf  (karmaşıklık: minlen, minclass…)
  - /etc/pam.d/common-password (+ system-auth)  (pam_pwquality, pam_pwhistory)
  - /etc/pam.d/common-auth (+ system-auth)      (pam_faillock / pam_tally2)

Sonra zayıf veya eksik politikaları bulgu olarak raporlar; her bulguya
düzeltme önerir. Sıfır harici bağımlılık.
"""

__version__ = "0.1.0"
