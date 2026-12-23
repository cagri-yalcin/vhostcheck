# 🔎 VhostCheck

[![tests](https://img.shields.io/github/actions/workflow/status/cagri-yalcin/vhostcheck/tests.yml?branch=main&label=tests&logo=github)](https://github.com/cagri-yalcin/vhostcheck/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/Python-3.10+-3776AB?logo=python&logoColor=white)
![dependencies](https://img.shields.io/badge/dependencies-0-success)
![license](https://img.shields.io/badge/license-MIT-blue)

**Finds security holes in nginx configurations, and proves every one of its rules on a real nginx.**
`nginx -t` says whether a configuration can be read. It does not say that a missing slash hands out
your password file.

![curl reads a password file, passes a lock and plants a cookie on a server whose configuration nginx calls fine; VhostCheck names the lines](docs/demo.png)

*[`examples/weak.conf`](examples/weak.conf) on a local nginx with made-up files; the reasons and
repairs that VhostCheck prints are left out of the picture.*

## Use it

```bash
pip install git+https://github.com/cagri-yalcin/vhostcheck@v0.1.0

vhostcheck                              # /etc/nginx/nginx.conf and everything it includes
vhostcheck sites-available/shop.conf    # the file of one site
vhostcheck --rules                      # what each rule means
```

It reads files and nothing else: no request is sent, nothing is changed. Every finding names the
file and line, says why it matters and how to repair it.

| Exit code | Meaning |
|---:|---|
| 0 | nothing of level `--fail-on` or worse (default: medium) |
| 1 | findings |
| 2 | the configuration, or **an include it names, could not be read**: never reported as clean |

`--format json` is for other programs.

## The rules

| | Level | What can happen |
|---|---|---|
| VC01 | critical | `/static../` leaves the folder: `location /static` with `alias /x/static/` |
| VC02 | high | a link adds headers to your answer: `$uri` in a redirect, header or `proxy_pass` |
| VC03 | medium | one `add_header` in a location removes all security headers set above it |
| VC04 | low | security headers without `always` are missing on error pages |
| VC05 | critical | visitors choose the server that `proxy_pass` asks |
| VC06 | high | any website reads answers meant for a signed-in visitor (CORS) |
| VC07 | high | `allow` without `deny all` lets everybody in |
| VC08 | high | `location ~ \.txt$` answers for files under the locked `/admin` |
| VC09 | high | `root /` or `root /etc` |
| VC10 | medium | `.git` and `.env` are served |
| VC11 | medium | folders are listed |
| VC12 | medium | TLS 1.0 and 1.1, or SSL |
| VC13 | low | the status page is open |
| VC14 | low | the version is announced |

## How the claims are checked

**Rules.** [`tests/cases.py`](tests/cases.py) holds 26 pairs: a configuration with the hole and the
same one repaired. For each pair a test starts nginx twice and *uses* the hole: it reads the file
outside the folder, plants the cookie, reaches the inner server. The test passes only if

|  | the hole works | VhostCheck reports it |
|---|:---:|:---:|
| weak | yes | yes |
| repaired | no | no |

This changed the tool. `rewrite ^/(.*)$ https://…/$1` looks as dangerous as `$uri`, but nginx encodes
that group again, so it is not reported. `[^/]*` in a location is dangerous, because it matches a
line break and `.*` does not.

The newest nginx taught it something as well. The test for `root /` failed on 1.31.11: with
[a change that first came in that version](https://github.com/nginx/nginx/commit/69b110d) that line no longer means
the whole system. It means the folder of nginx itself, `/etc/nginx` in most packages, so the
configuration is handed out instead of `/etc/passwd`. The hole moved; it did not close.

**Parser.** 400 random words, full of quotes and backslashes, are given to nginx, which answers with
what it read; the parser has to read the same. The trees of 1,000 random files and of all pairs are
compared with [crossplane](https://github.com/nginxinc/crossplane).

**Configurations of others**, on 23 December 2026: the three deliberately broken ones of
[Vulhub](https://github.com/vulhub/vulhub/tree/master/nginx/insecure-configuration) are all found
(VC02, VC01, VC03). The carefully made `nginx.conf` of
[h5bp](https://github.com/h5bp/server-configs-nginx) gets no finding.

```bash
pip install -e ".[dev]"   # and an nginx
pytest                    # 111 tests; two need nginx 1.29.3 or newer
```

CI runs them with the nginx of Ubuntu and with the newest one from nginx.org.

## Compared with gixy

[gixy](https://github.com/yandex/gixy), today continued as
[gixy-ng](https://github.com/dvershinin/gixy), is older and knows many more rules. Use it as well.
I ran gixy-ng 0.2.71 on the 26 pairs: it tells weak from repaired in 18 of them. Not told apart
were a CORS header that repeats every origin, a lock that another location goes around, hidden files,
folder listings, `root /etc`, headers without `always`, TLS 1.0 (reported in both, for another reason) and a
named group (reported in both). The pairs are mine, so this measures the overlap, not which tool is better.

## What it does not do

- It reads the configuration, not the server: it does not know whether a `.git` folder exists, what
  the application behind nginx does, or which nginx version runs.
- `if` blocks are looked at only for CORS. Values that come from Lua, njs or a `map` are trusted.
- VC08 tries common file endings. A lock that is passed in another way is not found.
- VC02 is about the pair `%0d%0a` and a lone `%0a`. A lone carriage return, which some old programs
  also take for a line end, is not looked at.
- No finding means that these 14 rules found nothing. It does not mean that the server is safe.

Developed with Claude (AI); every claim above is backed by a test or by a command you can run.

## Türkçe özet

nginx ayar dosyasını okuyup güvenlik açıklarını bulur: klasör dışına çıkan `alias`, bağlantıyla
başlık eklenmesi, alt blokta kaybolan güvenlik başlıkları, atlatılan `/admin` kilidi ve benzeri 14
kural. Her kural gerçek nginx'te denenir: açık önce kullanılır, düzeltilince hem açık hem bulgu
kaybolur. Okunamayan bir dosya varsa sonuç asla "temiz" denmez.
