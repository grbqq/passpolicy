# passpolicy

**Linux parola ve hesap politikası denetçisi.**

`/etc/login.defs`, `pwquality.conf` ve PAM yapılandırmasını okur; parola
politikasının zayıf noktalarını bulur ve her bulgu için **ne yazılacağını**
söyler.

Çoğu sunucuda parola politikası "kurulmuş" sanılır çünkü `pam_pwquality.so`
bir yerde geçer. Ama `pwquality.conf` boşsa veya `minlen` düşükse hiçbir şey
uygulanmıyordur.

Sıfır harici bağımlılık.

## Kurulum

```bash
git clone https://github.com/grbqq/passpolicy.git
cd passpolicy
# bağımlılık yok
```

## Kullanım

```bash
# sistemi denetle
python -m passpolicy

# hangi dosyalar okunuyor?
python -m passpolicy --show-paths

# JSON / HTML
python -m passpolicy --json
python -m passpolicy --html rapor.html

# CI kapısı: high bulgu varsa çıkış kodu 1
python -m passpolicy --fail-on high

# göç/test için kök dizin
python -m passpolicy --base /tmp/incelenen-kok

# tek tek dosya ver
python -m passpolicy --login-defs ./login.defs --pwquality ./pwquality.conf

# doğru ayarları da göster
python -m passpolicy --show-ok
```

## Çıktı örneği

```
puan: F  (18/100)

[HIGH  ] PP004 ENCRYPT_METHOD = MD5   (yaşlanma)
         Zayıf hash algoritması: MD5. Hızlı hash'ler offline kırılabilir.
         düzeltme: ENCRYPT_METHOD YESCRYPT

[HIGH  ] PP005 minlen = 6   (karmaşıklık)
         Minimum uzunluk 6 — 12 önerilir.
         düzeltme: minlen = 12

[MEDIUM] PP008 pam_pwhistory = (yok)   (geçmiş)
         Parola geçmişi tutulmuyor — kullanıcı eski parolasını tekrar seçebilir.
         düzeltme: password requisite pam_pwhistory.so remember=5

[HIGH  ] PP010 pam_faillock = (yok)   (kilitleme)
         Başarısız giriş sonrası hesap kilitleme yok — brute-force
         sınırsız deneyebilir.
         düzeltme: auth required pam_faillock.so preauth audit deny=5 unlock_time=900
```

## Kontroller (10)

| Kural | Alan | Ne denetler | Öneri |
|---|---|---|---|
| PP001 | yaşlanma | `PASS_MAX_DAYS` | ≤ 365 |
| PP002 | yaşlanma | `PASS_MIN_DAYS` | ≥ 1 |
| PP003 | yaşlanma | `PASS_WARN_AGE` | 7 |
| PP004 | yaşlanma | `ENCRYPT_METHOD` | YESCRYPT |
| PP005 | karmaşıklık | `minlen` | ≥ 12 |
| PP006 | karmaşıklık | `minclass` | ≥ 3 |
| PP007 | PAM | `pam_pwquality` yüklü mü | zorunlu |
| PP008 | geçmiş | `pam_pwhistory remember=` | ≥ 5 |
| PP009 | PAM | `retry=` | 3 |
| PP010 | kilitleme | `pam_faillock deny=/unlock_time=` | 5 / 900 sn |

## Neden bu üç kaynak birden?

Linux'ta parola politikası **tek bir dosyada değildir** ve en sık hata
şudur: `pwquality.conf`'a `minlen = 14` yazılır ama PAM'e `pam_pwquality.so`
eklenmemiştir — **ayarlar hiç okunmaz**.

`passpolicy` bunu ayrı bir kontrol (PP007) olarak yakalar.

Ayrıca `minlen` değeri iki yerden gelebilir:
- `pwquality.conf` içinde `minlen = 12`
- PAM satırında `pam_pwquality.so minlen=12`

Araç ikisini de okur (dosya öncelikli), PAM argümanı varsa onu da değerlendirir.

## PAM ayrıştırma

Köşeli parantezli kontroller (`[success=1 default=ignore]`) doğru ayrıştırılır:

```
password [success=1 default=ignore] pam_unix.so yescrypt
         └──── kontrol ────┘        └ modül ┘ └args┘
```

`pam_cracklib` (eski ad) ve `pam_tally2` (faillock öncesi) de tanınır.

## Puanlama

```
başlangıç 100 · high -18 · medium -10 · low -4
```

| Not | Puan |
|---|---|
| A | ≥ 90 |
| B | ≥ 80 |
| C | ≥ 70 |
| D | ≥ 60 |
| E | ≥ 50 |
| F | < 50 |

## Örnek: kötü yapılandırma → F

```
PASS_MAX_DAYS   99999
PASS_MIN_DAYS   0
ENCRYPT_METHOD  MD5

pwquality.conf:
minlen = 6

PAM: pam_pwquality var ama minclass yok, pwhistory yok, faillock yok
```

Bu yapılandırma gerçekten test edildi: **F (18/100)** — 3 high, 2 medium, 2 low.

## Test

```bash
python -m pytest tests/ -q      # 52 test
```

Testler dosya erişimi olmadan (`System` nesnesi doğrudan kurularak) çalışır
ve geçici dizinlerde gerçek dosya okumayı da sınar.

## Dağıtım notları

| Dağıtım | `common-password` | `system-auth` |
|---|---|---|
| Debian/Ubuntu | ✓ | — |
| RHEL/Fedora | — | ✓ |

Araç ikisini de arar (`common-*` yoksa `system-auth` / `password-auth`).

## Sınırlar

- Yalnızca **politika yapılandırmasını** okur; `/etc/shadow` içeriğine
  (hash'lere) dokunmaz
- Çalışan PAM yığınını test etmez (`pamtester` gerekir)
- NIST SP 800-63B "süreli değişim zorunlu olmasın" görüşü ile CIS
  Benchmark "365 gün" önerisi çelişir; araç CIS'i temel alır ve NIST
  alternatifini düzeltme metninde belirtir
- `systemd` / SSSD / LDAP taraflı politika denetlenmez
- macOS desteklenmez (PAM yerine farklı mekanizma kullanır)

## Lisans

MIT
