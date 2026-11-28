# معماری هستهٔ «رهیاب» (Rahyab Core)

> نسخه 0.1.0-dev — هستهٔ چندسکویی به زبان Go برای اتصال به Cloudflare WARP با روش‌های ضد DPI، با تمرکز بر شبکه‌های ایران.

---

## ۱. هدف و اصول طراحی

| اصل | پیاده‌سازی |
|---|---|
| **یک هسته، همهٔ سکوها** | یک ماژول Go که برای Android (`.aar`)، iOS/macOS (`.xcframework`)، Windows (`.dll`)، Linux (`.so`) و CLI ساخته می‌شود. |
| **بدون روت به‌صورت پیش‌فرض** | همهٔ روش‌های پیش‌فرض فقط با سوکت معمولی کار می‌کنند. روش‌هایی که بستهٔ جعلی (raw packet) لازم دارند، فقط وقتی روت/ادمین و موتور zapret2 موجود باشد فعال می‌شوند. |
| **تشخیص توانایی دستگاه** | لایهٔ `caps` قبل از هر اسکن مشخص می‌کند دستگاه چه کاری می‌تواند بکند؛ استراتژی‌های اجرانشدنی اصلاً تست نمی‌شوند (با دلیل گزارش می‌شوند). |
| **اسکن بدون VPN سیستمی** | هر تست داخل یک پشتهٔ شبکهٔ درون‌برنامه‌ای (gVisor netstack) انجام می‌شود؛ نیازی به برقراری VPN سیستم‌عامل برای تست نیست. |
| **راستی‌آزمایی واقعی** | موفقیت یعنی `cdn-cgi/trace` از داخل تونل `warp=on` یا `warp=plus` برگرداند؛ «هندشیک موفق» به‌تنهایی کافی نیست. |
| **یادگیری به ازای هر شبکه** | نتیجهٔ استراتژی‌ها برای هر شبکه (مثلاً `mci`، `irancell`، `wifi:Home`) جدا ذخیره و رتبه‌بندی می‌شود. |
| **Clean-room** | هیچ کدی از Zarp (GPL-3.0) کپی نشده؛ از zapret2 و usque (MIT) فقط با ذکر در `NOTICE` استفاده شده است. |

---

## ۲. نمای کلی

```
                 ┌──────────────────────── Front-end (بعداً) ────────────────────────┐
                 │  Android (Kotlin)   iOS/macOS (Swift NE)   Windows (C#/Qt)   CLI    │
                 └──────┬──────────────────────┬──────────────────────┬──────────────┘
                        │ gomobile (mobile/)   │ c-shared (cbridge/)  │ cmd/rahyab
                        ▼                      ▼                      ▼
              ┌───────────────────────────── engine ─────────────────────────────┐
              │ EnsureAccount · Scan · TestStrategy · Connect · failover · Best  │
              └──┬──────────┬──────────┬───────────┬───────────┬────────────┬────┘
                 │          │          │           │           │            │
              strategy    probe       caps       warp        tunnel     rawengine
           (کاتالوگ،   (trace،   (TTL/OOB/   (API، حساب،  (MASQUE pump،  (nfqws2 /
            فرمت متنی،  امتیاز و  روت/موتور)  endpointها،  WireGuard،    winws2 فقط
            zapret2)    ذخیره)               MASQUE dial،  SharedDevice،  با روت)
                 │                            WG probe)    SOCKS5، TUN)
                 ▼                               │            │
              desync ◄───── tlsx · quicx · blobs │            │
     (split/disorder/tlsrec/                     ▼            ▼
      chunk/delay/oob،                         netx (protect سوکت، bind به interface)
      UDP decoys با TTL)
```

### مسیر داده

```
SOCKS mode:  App ──SOCKS5──► tunnel.SOCKS5 ──► netstack ──┐
TUN mode:    OS TUN fd ─────► SharedDevice.Handle ────────┤
                                                          ▼
                                   ┌───── MASQUE (CONNECT-IP) ─────┐   یا   ┌── WireGuard ──┐
                                   │ HTTP/3: QUIC + datagrams      │        │ wireguard-go   │
                                   │ HTTP/2: TLS/TCP + capsules    │        │ + NoiseBind    │
                                   └──────────────┬────────────────┘        └───────┬────────┘
                                                  │ سوکت protect‌شده (netx)          │
                                     desync: decoy/split/tlsrec/oob            decoyهای UDP
                                                  ▼                                   ▼
                                       Cloudflare WARP edge (162.159.198.x / 162.159.192.x …)
```

---

## ۳. بسته‌ها

| بسته | مسئولیت | نکات |
|---|---|---|
| `tlsx` | پارس ClientHello، ساخت ClientHello جعلی، **markerها** به سبک zapret2 (`1`, `host`, `endhost`, `sld`, `midsld`, `endsld`, `sniext+1`, `extlen`, `method`)، تکه‌کردن TLS record | پایهٔ همهٔ روش‌های TCP |
| `quicx` | ساخت/پارس QUIC Initial (کلیدهای v1، header protection) | برای decoyهای `quic@<sni>` |
| `blobs` | payloadهای جعلی: blobهای zapret2 (`quic_google`, `tls_google`, `stun`, `dns`, `dtls`, `wg_init`, `quic_short`) + مولدها `quic@sni`, `tls@sni`, `rnd@n-m`, `zero@n`, `hex@..` | |
| `desync` | **TCPPlan**: split، disorder (سگمنت اول با TTL پایین)، tlsrec (ثابت یا تصادفی)، chunk، delay، OOB — روی اولین write اعمال می‌شود. **UDPPlan**: ارسال decoy از *همان سوکت* قبل از هندشیک، با TTL اختیاری و فاصله | کاملاً بدون روت |
| `dnsx` | resolve نام‌ها روی شبکهٔ فیلترشده: DNS سیستم + DoH موازی، رد پاسخ مسموم، کش | برای API، mirrorهای کاتالوگ و گزارش عیب‌یابی |
| `netx` | `Dialer` با `Protector` (معادل `VpnService.protect`) و bind به interface (Linux `SO_BINDTODEVICE`، macOS `IP_BOUND_IF`، Windows `IP_UNICAST_IF`) | اگر protect شکست بخورد سوکت استفاده **نمی‌شود** (جلوگیری از حلقهٔ VPN) |
| `warp` | کلاینت API (ثبت دستگاه، enroll کلید P-256 برای MASQUE، کلید Curve25519 برای WG، لایسنس WARP+)، ذخیرهٔ اتمیک حساب، فهرست endpointها و `Rotator`، `DialMasque` (H3/H2)، `ProbeWireGuard` (ساخت handshake initiation بدون wireguard-go) | IPهای جایگزین API در صورت مسدود بودن DNS؛ desync روی TLS خود API هم قابل اعمال است |
| `tunnel` | پمپ بستهٔ MASQUE با reconnect و backoff، WireGuard با `NoiseBind` (decoy قبل از هر initiation، بایت‌های reserved)، `SharedDevice` (تعویض تونل بدون بستن TUN)، SOCKS5 (CONNECT + UDP ASSOCIATE + احراز هویت)، `TUNFromFD` و `CreateTUN` | |
| `strategy` | مدل استراتژی، فرمت متنی، import آرگومان‌های zapret2، کاتالوگ داخلی (`catalog_ir.txt`)، `Select`/`Rank` بر اساس توانایی | |
| `caps` | تشخیص: TTL در TCP/UDP، OOB، روت/ادمین، وجود `nfqws2`/`winws2` و nft/iptables | |
| `rawengine` | اجرای موتور zapret2 **فقط برای endpoint تونل** (قانون nft محدود به همان IP/پورت، حذف خودکار) | باینری جدا اجرا می‌شود، لینک نمی‌شود |
| `probe` | `CheckTrace` و `Store` (امتیازدهی: تأخیر، تأیید دوباره، شکست‌های پیاپی، قدمت نتیجه) | |
| `routing` | قوانین مسیریابی انتخابی (`proxy`/`direct`/`block` بر اساس دامنه، پسوند، کلیدواژه، CIDR و GeoIP ایران)، `routing.Dialer` برای SOCKS، و `TUNRoutes` (مکمل بازه‌های مستقیم برای `addRoute`) | دادهٔ GeoIP ایران از RIPE NCC داخل باینری |
| `update` | بستهٔ امضاشدهٔ Ed25519 (کاتالوگ استراتژی، قوانین، endpointها)، دریافت از چند mirror یا import فایل، محافظت در برابر replay و انقضا | |
| `engine` | API سطح بالا: حساب، اسکن، اتصال، پایش سلامت و failover، اعمال بستهٔ به‌روزرسانی، گزارش عیب‌یابی (`Diagnose`) | |
| `mobile` | API قابل bind با gomobile (رشته JSON، `Protector`، `Callback`) | |
| `cbridge` | کتابخانهٔ C (`RahyabInvoke` JSON-RPC، `RahyabNextEvent`، `RahyabFree`) | |
| `cmd/rahyab` | CLI | |
| `internal/wgtest`, `internal/masquetest` | سرور WireGuard و MASQUE (H3 و H2) محلی برای تست end-to-end بدون اینترنت | |

---

## ۴. استراتژی‌ها

### ۴.۱ فرمت متنی

هر خط یک استراتژی:

```
id | name | transport | steps | tags
```

- **transport**: `masque-h3` (`h3`)، `masque-h2` (`h2`)، `wireguard` (`wg`)
- **steps** (با فاصله جدا، `-` یعنی بدون desync):

| step | معنی | نیاز |
|---|---|---|
| `split:pos=1,midsld` | تقسیم TCP در markerها | — |
| `disorder:pos=1,midsld[:ttl=1]` | سگمنت اول با TTL پایین (DPI می‌بیند، سرور نه) | TTL در TCP |
| `tlsrec:pos=sniext+1` / `tlsrec:rnd=10-30` | تکه‌کردن ClientHello در چند TLS record | — |
| `chunk:len=10-30` | سگمنت‌های تصادفی | — |
| `delay:ms=5-15` | مکث بین سگمنت‌ها | — |
| `oob:pos=midsld[:byte=0]` | یک بایت urgent (DPI را از همگامی خارج می‌کند) | OOB |
| `fake:blob=<blob>:repeats=N[:ttl=N][:gap=3ms]` | decoyهای UDP قبل از هندشیک | TTL در UDP اگر `ttl` |
| `settle:ms=N` | مکث بعد از decoyها | — |
| `--lua-desync=... --payload=...` | آرگومان zapret2؛ اگر قابل ترجمه باشد به روش سوکتی تبدیل می‌شود، وگرنه کل پروفایل برای موتور روت نگه داشته می‌شود (هرگز نیمه‌نیمه) | روت اگر ترجمه نشود |

نمونه‌ها:

```
my-h2   | تقسیم سفارشی       | h2 | tlsrec:pos=sniext+1 split:pos=1,host+1 delay:ms=1-3 | ir,mobile
my-wg   | WG با DNS جعلی     | wg | fake:blob=dns:repeats=3                              | ir
my-raw  | zapret2 با md5sig  | h2 | --payload=tls_client_hello --lua-desync=fake:blob=fake_default_tls:tcp_md5 --lua-desync=multisplit:pos=1,midsld | root
```

استراتژی‌های سفارشی کاربر با پیشوند `custom-` اضافه می‌شوند و هیچ‌وقت استراتژی داخلی را بازنویسی نمی‌کنند. `Strategy.ZapretArgs()` هر استراتژی را به آرگومان zapret2 برمی‌گرداند (برای اشتراک‌گذاری یا موتور روت).

### ۴.۲ کاتالوگ داخلی (`strategy/catalog_ir.txt`)

ترتیب = احتمال اولیهٔ موفقیت. پس از اسکن، ترتیب واقعی از نتایج همان شبکه می‌آید.

- **WireGuard**: decoyهای تصادفی (شبیه AmneziaWG)، DNS، STUN، ترکیبی، بزرگ، با TTL پایین.
- **MASQUE/H3**: Initialهای QUIC جعلی با SNI داخلی (aparat، digikala) یا Google، با/بدون TTL پایین، نویز تصادفی.
- **MASQUE/H2**: تکه‌کردن TLS record در SNI، الگوی fragment شبیه Xray، split در `1,midsld` / `1,host` / `1,sld,endsld`، disorder، OOB، ترکیب‌ها.
- **فقط روت**: fake با md5sig/badsum + multisplit، seqovl، multidisorder واقعی، QUIC fake با badsum.
- **کنترل**: هر سه transport بدون desync (شاید WARP در آن شبکه اصلاً مسدود نباشد).

> **یافتهٔ میدانی (تست روی شبکهٔ واقعی Cloudflare):** decoyهای شبیه QUIC (`quic@...`, `quic_google`) روی پورت‌های WireGuard باعث می‌شوند لبهٔ Cloudflare کل جریان را دور بریزد؛ بنابراین برای `wireguard` فقط DNS/STUN/تصادفی استفاده می‌شود. برای MASQUE/H3 همان decoyها بی‌مشکل‌اند.

### ۴.۳ لایهٔ توانایی

```go
type Capabilities struct {
    TCPTTL, UDPTTL, OOB, Root, RawEngine bool
    RawEngineBin string
}
```

`strategy.Select` استراتژی‌هایی را که نیازشان برآورده نمی‌شود کنار می‌گذارد و دلیل را برمی‌گرداند (مثلاً «device cannot change the TCP TTL»). در Android بدون روت معمولاً `UDPTTL` و `OOB` فعال‌اند و `TCPTTL` بسته به کرنل.

### ۴.۴ موتور روت (`rawengine`)

وقتی `Root && nfqws2/winws2` موجود باشد:

1. Linux/Android: جدول `inet rahyab` در nftables فقط بسته‌های **همان endpoint** را به NFQUEUE می‌فرستد (۱۲ بستهٔ اول اتصال، با `bypass` تا در صورت کرش موتور اینترنت قطع نشود). Windows: فیلتر WinDivert محدود به IP/پورت endpoint.
2. `nfqws2 --qnum=… --fwmark=… --filter-tcp/udp=… --ipset-ip=… <پروفایل>` اجرا می‌شود.
3. هنگام توقف: SIGINT → حذف جدول nft. جدول ماندهٔ قبلی (کرش) قبل از شروع پاک می‌شود.

باینری‌های zapret2 همراه برنامه توزیع نمی‌شوند مگر توسط سازندهٔ محصول (MIT)؛ مسیر با `ZapretDir` داده می‌شود.

---

## ۵. جریان‌ها

### ۵.۱ ثبت دستگاه

- **MASQUE**: ثبت با کلید WG موقت → `PATCH /reg/{id}` با کلید عمومی P-256 (`secp256r1`، `tunnel_type=masque`) → ذخیرهٔ کلید سرور (PEM) برای pin کردن. اگر enroll نیمه‌کاره بماند، دفعهٔ بعد همان دستگاه ادامه داده می‌شود (دستگاه تکراری ساخته نمی‌شود).
- **WireGuard**: کلید Curve25519 + سه بایت `reserved` از `client_id`.
- **یافتن آدرس API** (`dnsx`): DNS سیستم و چند DoH عمومی (Cloudflare، Google، Quad9، AdGuard، OpenDNS، DNS.SB، Mullvad) **هم‌زمان** پرسیده می‌شوند؛ اتصال به DoH با IP ثابت و تأیید گواهی به نام همان سرویس است و سوکت‌ها protect می‌شوند. پاسخ‌های جعلی (صفحهٔ مسدودی `10.10.34.x`، آدرس‌های خصوصی/رزرو) **رد** می‌شوند و اولین پاسخ سالم برنده است؛ سرویسی که آخرین بار جواب داده دفعهٔ بعد اول امتحان می‌شود. پاسخ‌ها طبق TTL (۱ تا ۱۰ دقیقه) کش می‌شوند و با عوض شدن شبکه پاک می‌شوند. آدرس‌های ثابت `DefaultAPIFallbackIPs` همیشه پشت سر نتایج DNS اضافه می‌شوند.
- **اتصال موازی به API**: آدرس‌ها (اول IPv4) با فاصلهٔ ۴۰۰ میلی‌ثانیه یا بلافاصله پس از شکست قبلی، هم‌زمان امتحان می‌شوند (happy-eyeballs) و اولین handshake موفق TLS برنده است؛ یک IP سیاه‌چاله‌شده دیگر ۱۰ ثانیه هزینه ندارد.
- اگر API مستقیماً در دسترس نباشد، همان desyncهای H2 روی TLS خود API امتحان می‌شوند و روش موفق برای `api:<network>` به خاطر سپرده می‌شود. خطای HTTP از API (مثلاً 429) یعنی «مسدود نیست» و تلاش بیشتر انجام نمی‌شود.
- پیش از ثبت، **کاربر باید شرایط استفادهٔ WARP را بپذیرد** (CLI: `--accept-tos`).

### ۵.۲ اسکن

```
candidates = (بهترین‌های قبلی همین شبکه) + (ترتیب کاتالوگ) + (کنترل‌ها در انتها)
برای هر استراتژی (پشت‌سرهم، نه موازی — تست‌های هم‌زمان روی جدول جریان DPI و موتور روت اثر می‌گذارند):
    netstack تازه → up(strategy, endpoint) → CheckTrace (warp=on|plus)
    اگر موفق و Confirm: یک اتصال مستقل دوم → confirmed
    ثبت در Store (مگر NoRecord، مثلاً وقتی VPN دیگری فعال است)
Quick: بعد از Want استراتژی confirmed متوقف می‌شود.
```

- endpoint: آخرین endpoint موفق همان استراتژی، وگرنه `Rotator` (هر تست endpoint متفاوت از قبلی).
- **WireGuard**: هر تلاش با سوکت تازه (پورت مبدأ جدید + decoyها از نو). اگر DPI یا لبهٔ شبکه کل جریان را دور بریزد، retransmitهای خود WireGuard روی همان سوکت هرگز موفق نمی‌شوند — این تغییر در تست واقعی نرخ شکست کاذب را حذف کرد.
- اسکن endpointهای WG: `ScanEndpoints` با `ProbeWireGuard` موازی (پیش‌فرض ۳۲ هم‌زمان)، مرتب بر اساس RTT، و جایگزینی Rotator.

### ۵.۳ اتصال و پایداری

```go
ss, _ := eng.Connect(ctx, engine.ConnectOptions{
    Strategy: "auto",                 // یا id
    Device:   tunDev,                 // nil = حالت SOCKS5
    SOCKSAddr: "127.0.0.1:1080",
    Transports: []string{"masque-h3", "masque-h2"},
    AutoFailover: true,
})
```

- **auto — مسابقهٔ کاندیداها** (`engine/race.go`): به جای امتحان پشت‌سرهم، تا ۳ کاندیدا هم‌زمان handshake می‌کنند؛ هر ۱.۵ ثانیه (یا بلافاصله پس از شکست یکی) نفر بعدی شروع می‌شود و اولین موفق برنده است؛ بقیه لغو و بسته می‌شوند. فقط handshake مسابقه می‌دهد؛ برنده سپس به دستگاه وصل و (در صورت `Verify`) با trace بررسی می‌شود — اگر trace رد شد، بقیه دوباره مسابقه می‌دهند. ترتیب کاندیداها «متنوع» می‌شود: بعد از بهترین، بهترینِ هر transport دیگر می‌آید، تا اگر کل QUIC بسته باشد همهٔ جایگاه‌ها با H3 پر نشوند (در تست: QUIC سیاه‌چاله → اتصال H2 در ۱.۵ ثانیه به جای ده‌ها ثانیه). استراتژی‌های موتور روت (که فیلتر بستهٔ کل سیستم را عوض می‌کنند) هرگز مسابقه نمی‌دهند و در آخر پشت‌سرهم امتحان می‌شوند. استراتژی انتخابی کاربر اول به تنهایی امتحان می‌شود.
- failover هم از همین مسابقه استفاده می‌کند.
- **MASQUE**: reconnect خودکار با backoff نمایی (حداکثر ۳۰ ثانیه)؛ در تلاش‌های زوج endpoint عوض می‌شود. `tls: access denied` یعنی کلید باطل شده → پاک‌کردن پروفایل و ثبت مجدد.
- **رفتار لبهٔ Cloudflare (اندازه‌گیری‌شده، ربطی به سانسور ندارد):**
  - **WireGuard:** لبه هر جریان UDP را (بر اساس آدرس و پورت مبدأ) به یک سرور می‌دهد و حدود ۳۰٪ جریان‌ها برای یک دستگاه هرگز جواب نمی‌دهند؛ نتیجه برای یک پورت مبدأ ثابت است (همان پورت همیشه موفق یا همیشه ناموفق). بنابراین مسابقه و تست WG از **دو سوکت هم‌زمان** probe می‌کنند (`probePair`) و تونل واقعی **همان پورت مبدأ برنده** را دوباره bind می‌کند (`NoiseBind.Port`). نتیجه: اتصال WG از ~۱۰ ثانیه به کمتر از ۱ ثانیه رسید و «شکست» کاذب WG در اسکن و گزارش عیب‌یابی از بین رفت.
  - **MASQUE روی HTTP/2:** بخشی از اتصال‌های TCP به `162.159.198.2:443` (و همهٔ اتصال‌ها به `.1:443`) به میزبان عمومی `*.cloudflareclient.com` می‌رسند که گواهی دیگری دارد و به CONNECT-IP پاسخ ۴۰۰ می‌دهد. این حالت با خطای `ErrWrongBackend` جدا می‌شود و دیالر تا ۵ بار با اتصال تازه تلاش می‌کند؛ قبلاً حدود ۲۰٪ تست‌های H2 به اشتباه «مسدود» ثبت می‌شدند.
- **پایش سلامت** (پیش‌فرض هر ۱۵ ثانیه): MASQUE متوقف شده، یا WG بدون هندشیک بیش از ۳.۵ دقیقه → **failover** به استراتژی بعدی (اول امتحان‌نشده‌ها، بعد بقیه، در آخر همان استراتژی).
- **SharedDevice**: در حالت TUN، fd سیستم‌عامل یک بار باز می‌شود و هر تونل جدید یک `Handle` می‌گیرد؛ تعویض استراتژی بدون بستن VPN سیستم‌عامل انجام می‌شود. چون آدرس IP رابط در MASQUE و WG متفاوت است، در حالت TUN فقط استراتژی‌هایی با همان آدرس‌ها مجازند (`Transports` را مطابق آدرس‌های TUN بدهید). در حالت SOCKS برای هر تونل netstack تازه ساخته و upstream سرور SOCKS به‌صورت اتمیک عوض می‌شود.

---

### ۵.۴ کاهش تأخیر H3 (clamp کردن MSS)
مسیر QUIC با بسته‌های ~۱۲۰۰ بایتی شروع می‌شود؛ بستهٔ IP داخلی ۱۲۸۰ بایتی در ابتدا جا نمی‌شد و با ICMP «packet too big» برمی‌گشت و هر اتصال TCP جدید چند صد میلی‌ثانیه معطل PMTUD می‌ماند. هسته اکنون MSS بسته‌های SYN (IPv4/IPv6، با به‌روزرسانی افزایشی checksum) را در تونل H3 به **۱۱۶۰** محدود می‌کند (`tunnel/mss.go`). نتیجه روی WARP واقعی: اولین اتصال از ~۲۵۵ms به **۵۷–۶۸ms** رسید. قابل تنظیم با `Config.ClampMSS` (`-1` = خاموش)؛ روی H2 اعمال نمی‌شود.

### ۵.۵ مسیریابی انتخابی (Split routing)
فرمت قوانین (اولین تطابق برنده است):
```
direct suffix:ir            # همهٔ دامنه‌های .ir
direct domain:digikala.com  # دقیقاً همین دامنه و زیردامنه‌ها
direct geoip:ir             # بازه‌های IP ایران (RIPE)
direct geoip:private        # شبکهٔ محلی
block  keyword:ads
proxy  cidr:1.1.1.0/24
default proxy
```
- **حالت SOCKS**: `routing.Dialer` برای هر اتصال تصمیم می‌گیرد؛ ترافیک `direct` با سوکت protectشده مستقیم می‌رود و نام‌ها به‌طور پیش‌فرض محلی resolve **نمی‌شوند** (حریم خصوصی؛ در صورت نیاز `ResolveForIPRules`).
- **حالت TUN (Android/Windows)**: قوانین IP به **مسیرها** تبدیل می‌شوند: `TUNRoutes` کل فضای آدرس منهای بازه‌های مستقیم را برمی‌گرداند تا ترافیک آن بازه‌ها اصلاً وارد VPN نشود. با `MaxRoutes≈600` جدول کوچک می‌ماند (ایران: v4=275، v6=45 مسیر؛ بدون محدودیت ۸۲۱۸/۴۴۴۶). بازه‌های ریزی که حذف می‌شوند امن از تونل می‌روند. قوانین دامنه در TUN فقط از طریق per-app یا DNS قابل اعمال‌اند.
- قوانین پیش‌فرض ایران `routing.DefaultRulesIR` است و بستهٔ به‌روزرسانی می‌تواند آن را جایگزین کند.

### ۵.۶ به‌روزرسانی امضاشدهٔ کاتالوگ
روش‌های DPI در ایران سریع تغییر می‌کنند؛ کاتالوگ، قوانین و endpointها بدون انتشار نسخهٔ جدید اپ به‌روز می‌شوند:
```
Bundle{version, issued, expires?, min_core, strategies, rules, endpoints{transport: "ip:port,..."}, notes}
Envelope{payload(base64 JSON), key_id, sig(Ed25519 روی payload)}
```
- فقط بسته‌ای پذیرفته می‌شود که با یکی از کلیدهای عمومی داخل اپ (`UpdateKeys`) امضا شده، **نسخه‌اش بزرگ‌تر** از نسخهٔ نصب‌شده (ضد replay/downgrade) و منقضی نشده باشد.
- توزیع: چند mirror (`UpdateURLs`؛ در صورت اتصال، دریافت از **داخل تونل**) یا فایل آفلاین (پیام‌رسان، QR) با `ImportCatalog`.
- بسته در `bundle.json` ذخیره و در هر اجرا دوباره اعتبارسنجی می‌شود. کاتالوگ خراب هرگز جایگزین کاتالوگ داخلی نمی‌شود و `rahyab sign` قبل از امضا کاتالوگ و قوانین را اعتبارسنجی می‌کند.
- کلید خصوصی را آفلاین نگه دارید (`rahyab keygen`).

### ۵.۷ گزارش عیب‌یابی (برای تست میدانی روی اپراتورها)
`Diagnose` در ~۱۰ ثانیه: DNS (تشخیص پاسخ مسموم `10.10.34.x`)، TLS به API و endpoint MASQUE (تشخیص reset مبتنی بر SNI)، QUIC Initial به endpointهای H3، handshake WireGuard، به‌همراه توانایی‌ها، نسخهٔ کاتالوگ و بهترین استراتژی‌های شبکه. خروجی JSON بدون کلید یا توکن است و یک جمع‌بندی قابل‌فهم دارد (مثلاً «UDP/QUIC مسدود است: masque-h2 را ترجیح دهید»). کاربر یا اپراتور تست می‌تواند آن را برای تیم بفرستد.

---

## ۶. یکپارچه‌سازی با سکوها

### Android
```kotlin
val core = Mobile.newCore(filesDir.path, "cell:" + operatorId, customText,
    object : Protector { override fun protect(fd: Long) = vpnService.protect(fd.toInt()) },
    callback)
core.register("all")                                  // بعد از پذیرش ToS
val addrs = JSONArray(core.addresses("masque"))       // 172.16.0.2 , 2606:...
core.setSplit("ir", "")                               // اختیاری: IPهای ایران خارج از VPN
val routes = JSONObject(core.tunRoutes(600, "", false)) // {"v4":[...],"v6":[...]}
val b = Builder().setMtu(1280).addAddress(addrs[0], 32).addDnsServer("1.1.1.1")
    .addDisallowedApplication(packageName)
routes.getJSONArray("v4").forEach { p -> b.addRoute(prefix(p), bits(p)) }
routes.getJSONArray("v6").forEach { p -> b.addRoute(prefix(p), bits(p)) }
val pfd = b.establish()
core.startTUN(pfd.detachFd().toLong(), "auto", "masque-h3,masque-h2")
```
- سوکت‌های تونل با `Protector` از VPN مستثنا می‌شوند؛ بدون آن حلقه ایجاد می‌شود.
- شناسهٔ شبکه را از `ConnectivityManager` بسازید (Wi-Fi SSID/BSSID هش‌شده، یا MCC-MNC اپراتور) و با `setNetwork` به‌روز کنید.
- اسکن را در `Dispatchers.IO` اجرا کنید؛ در حین VPN فعال دیگر، `no_record: true` بدهید.

### iOS / macOS
- در `NEPacketTunnelProvider`: fd رابط utun را پیدا کنید (روش متداول: جستجوی fd با `getsockopt(UTUN_OPT_IFNAME)`) و به `StartTUN` بدهید. سوکت‌های Network Extension خودبه‌خود از تونل مستثنا هستند (`Protector = nil`).
- محدودیت حافظهٔ ۵۰ مگابایتی Extension: حالت TUN را ترجیح دهید (netstack در مسیر داده نیست).

### Windows / Linux / macOS دسکتاپ (کتابخانه)
- `cbridge` → `rahyab.dll`/`librahyab.so` با رابط JSON:
```c
char* r = RahyabInvoke("{\"method\":\"init\",\"params\":{\"data_dir\":\"C:/Users/u/AppData/Roaming/Rahyab\",\"network_id\":\"home\"}}");
RahyabFree(r);
r = RahyabInvoke("{\"method\":\"start_socks\",\"params\":{\"addr\":\"127.0.0.1:1080\",\"strategy\":\"auto\"}}");
// رویدادها: حلقه روی RahyabNextEvent(500)
```
متدها: `init, version, caps, strategies, account, set_network, register, license, addresses, scan, cancel_scan, start_socks, start_tun, stop, status, results, set_split, rules, decide, tun_routes, catalog_version, update_import, update_fetch, diagnose`.

گزینه‌های `init` (و `Mobile.newCoreWithOptions`): `data_dir, network_id, custom, zapret_dir, no_raw, interface, device_name, update_keys[], update_urls[], clamp_mss, split ("none"|"ir"|"custom"), rules`.
- حالت TUN دسکتاپ: `tunnel.CreateTUN` (Windows: wintun.dll + ادمین) و پیکربندی آدرس/مسیر توسط front-end؛ سوکت‌های تونل را با `Interface` به کارت شبکهٔ فیزیکی bind کنید.

### اپ دسکتاپ (`desktop/`، Wails v3)

یک ماژول Go جدا (`desktop/go.mod` با `replace ../`) که هسته را مستقیم (بدون DLL) از راه `mobile.Core` صدا می‌زند؛ رابط Svelte 5 در exe جاسازی می‌شود. لایه‌های وابسته به سیستم‌عامل همه در `desktop/internal/` و پشت یک API یکسان‌اند:

| بسته | Windows | Linux | macOS |
|---|---|---|---|
| `sysproxy` (PAC روی `127.0.0.1`، ذخیره و بازگردانی دقیق، حتی پس از کرش) | WinINET (HKCU) | GNOME `gsettings` + KDE `kioslaverc` | `networksetup` برای همهٔ سرویس‌های فعال |
| `autostart` | کلید Run در HKCU | `~/.config/autostart/rahyab.desktop` (برای AppImage مسیر خود فایل AppImage) | LaunchAgent |
| `netid` (شناسهٔ شبکه + کارت مسیر پیش‌فرض) | جدول مسیر IP Helper | `/proc/net/route` + MAC روتر از `/proc/net/arp` | `route -n get default` |
| `helperctl` + `cmd/rahyab-tun` (حالت TUN) | Scheduled Task با SYSTEM، wintun، named pipe | `CAP_NET_ADMIN` روی فایل، fd از راه `SCM_RIGHTS` | مرحلهٔ بعد |
| `rivals` (تشخیص ابزار ناسازگار) | فهرست پروسه‌ها | `/proc` | — |

`Settings.Services` در `sysproxy` تنظیمات هر هدف را جدا نگه می‌دارد (هر سرویس شبکهٔ macOS، یا GNOME و KDE کنار هم) و مقدار خام هر سیستم (`Raw`، مثلاً حالت `manual` در GNOME یا `ProxyType=4` در KDE) هم ذخیره می‌شود تا بازگردانی دقیقاً همان چیزی باشد که بود.

**نصب helper در لینوکس:** بستهٔ deb در `postinst` نسخهٔ دارای قابلیت را در `/usr/libexec/rahyab/rahyab-tun` (مالک `root:rahyab`، مجوز 0750) می‌سازد و کاربر نصب‌کننده (`SUDO_USER`/`PKEXEC_UID`) را به گروه `rahyab` اضافه می‌کند؛ از ورود بعدی، حالت TUN بدون رمز کار می‌کند. کاربرانی که عضو گروه نیستند (یا هنوز دوباره وارد نشده‌اند)، و نسخه‌های AppImage و tar.gz، همان نصب یک‌بارهٔ pkexec در `/usr/local/lib/rahyab` را دارند. حذف بسته هر دو نسخه را پاک می‌کند و purge گروه را هم حذف می‌کند.

**گزارش ماندگار:** اپ دسکتاپ همهٔ رویدادها را در `<DataDir>/rahyab.log` هم می‌نویسد (با چرخش در ۱ مگابایت). DataDir در ویندوز `%APPDATA%\Rahyab` است. صفحهٔ «گزارش رویدادها» دکمهٔ «نمایش فایل گزارش» دارد.

**تست بدون رابط کاربری:** `TestBackendLive` (با `RAHYAB_LIVE=1`) کل مسیر اپ را بدون UI اجرا می‌کند: پذیرش شرایط، ثبت، اتصال در حالت پروکسی سیستم با WinINET واقعی، درخواست از راه پروکسی (`warp=on`)، قطع اتصال و بازگردانی پروکسی. CI این تست را روی Windows اجرا می‌کند. در سندباکس توسعه همان باینری ویندوز زیر Wine اجرا می‌شود.

**TUN در لینوکس:** helper در زمان اتصال توسط خود برنامه (به‌عنوان همان کاربر) اجرا می‌شود؛ قابلیت فایل `cap_net_admin=ep` به آن اجازهٔ ساخت آداپتور را می‌دهد و همین قابلیت به‌صورت ambient به `ip` و `resolvectl` منتقل می‌شود (systemd-resolved برای فرستندهٔ دارای `CAP_NET_ADMIN` سراغ polkit نمی‌رود). پروتکل همان `tunproto` ویندوز است (یک خط JSON پیکربندی، یک خط پاسخ) ولی به‌جای رله‌کردن بسته‌ها، fd آداپتور فرستاده می‌شود و برنامه آن را با `tunnel.TUNFromFD` (همان مسیر اندروید) باز می‌کند.

---

## ۷. CLI

```bash
rahyab caps
rahyab strategies                       # فهرست + دلیل ردشدن‌ها
rahyab register --accept-tos            # ثبت دستگاه MASQUE و WireGuard
rahyab -network mci scan -quick         # تا ۳ استراتژی تأییدشده
rahyab -network mci scan -transport masque-h2 -timeout 10s
rahyab test h2-tlsrec-sni
rahyab endpoints -n 300                 # یافتن endpointهای WG پاسخ‌دهنده
rahyab -network mci connect             # SOCKS5 روی 127.0.0.1:1080 با failover
rahyab connect -strategy wg-junk-rnd5 -socks 0.0.0.0:1080 -user u -pass p
rahyab -custom my.txt -zapret /opt/zapret2/nfq2 scan     # استراتژی سفارشی و موتور روت
rahyab results ; rahyab export-wg ; rahyab license <key>
rahyab connect -split ir                # سایت‌ها و IPهای ایران مستقیم
rahyab connect -rules 'block keyword:ads;direct suffix:ir;default proxy'
rahyab routes -max 600 -count           # مسیرهای TUN برای split
rahyab report                           # گزارش عیب‌یابی شبکه (‎-json برای ارسال)
# صاحب محصول:
rahyab keygen                           # جفت کلید Ed25519
rahyab sign -key priv.txt -strategies cat.txt -rules rules.txt \
  -endpoints 'masque-h3=162.159.198.1:443,162.159.198.2:4500' -expires-days 30 -o bundle.json
# کاربر:
rahyab -update-key <pub> update -file bundle.json
rahyab -update-key <pub> -update-url https://a/b.json,https://mirror/b.json update
```
کلیدها و mirrorها در نسخهٔ انتشار با `-ldflags "-X main.updateKeys=... -X main.updateURLs=..."` تعبیه می‌شوند.
گزینهٔ `-json` خروجی ماشینی می‌دهد؛ `-v` لاگ کامل.

---

## ۸. ساخت

```bash
make test            # همهٔ تست‌ها
make race            # با race detector
make vet             # gofmt + vet برای linux/windows/darwin/android
make cli-all         # باینری CLI برای ۶ سکو
make android         # dist/rahyab.aar   (gomobile)
make ios             # dist/Rahyab.xcframework
make windows-dll     # dist/rahyab.dll + rahyab.h  (mingw-w64)
make linux-so
```

---

## ۹. تست‌ها و راستی‌آزمایی

### تست‌های خودکار (بدون اینترنت)
| حوزه | پوشش |
|---|---|
| `tlsx`, `quicx`, `blobs` | پارس/ساخت ClientHello و QUIC Initial، markerها، blobها |
| `desync` | همهٔ planهای TCP/UDP روی سوکت واقعی loopback (تست‌های نیازمند TTL در TCP در صورت عدم پشتیبانی کرنل skip می‌شوند) |
| `warp` | چرخهٔ کامل حساب در برابر API جعلی (ثبت، enroll، تکرارناپذیری، ذخیره/بارگذاری، لایسنس، حذف)، **با desync روی TLS خود API** |
| `tunnel` | wireguard-go واقعی + decoy + SOCKS5 |
| `engine` | **همهٔ ۱۶ استراتژی MASQUE** (H3 با decoy و H2 با split/tlsrec/oob/fragment) در برابر سرور CONNECT-IP محلی با mTLS و pin کلید؛ اسکن سریع WG با تأیید دوگانه؛ اتصال SOCKS؛ حالت TUN با failover روی همان دستگاه |
| `rawengine`, `strategy`, `probe`, `mobile`, `netx` | تولید آرگومان/قوانین nft، import zapret2، رتبه‌بندی، API موبایل (split و routes)، protect سوکت |
| `dnsx` | DoH روی HTTP/2 با گواهی واقعی، رد پاسخ صفحهٔ مسدودی، برنده شدن سرویس سالم کندتر در برابر سرویس سریع مسموم، عدم انسداد با سرویس مرده، کش |
| `engine` (race) | ترتیب متنوع و اتصال سریع وقتی QUIC کاملاً سیاه‌چاله است |
| **fuzz** (`make fuzz`) | پارسر استراتژی، ClientHello، markerها، تکه‌کردن رکورد TLS، QUIC Initial، پاسخ DoH، بستهٔ امضاشده — دو panic واقعی (ClientHello کوتاه و طول token نامعتبر QUIC) با همین fuzz پیدا و رفع شد؛ ورودی‌های crash در `testdata/fuzz` به تست رگرسیون تبدیل شده‌اند. CI هر هدف را ۱۵ ثانیه fuzz می‌کند. |
| `routing` | تطابق دامنه/IP/GeoIP، محاسبهٔ مکمل مسیرها و بودجهٔ مسیر، Dialer |
| `update` | امضا/تأیید، کلید ناشناس، امضای نادرست، replay، انقضا، mirror خراب |
| `tunnel` (MSS) | clamp در SYN IPv4/IPv6 و درستی checksum |
| `cmd/rahyab` | keygen → sign → update، رد کاتالوگ/قوانین/endpoint نامعتبر، `-split`/`-rules`، `routes` |

همه با `-race` تمیز هستند.

### تست روی Cloudflare واقعی (از سندباکس توسعه، شبکهٔ بدون سانسور)
- ثبت دستگاه MASQUE و WireGuard ✔
- `h3-*` (decoy QUIC با SNI ایرانی/گوگل، TTL=4)، `h2-*` (tlsrec، split، fragment، OOB)، `wg-*` (rnd/DNS/STUN) → `warp=on` ✔
- اتصال SOCKS5 + curl: `warp=on`، دانلود ۱۰ مگابایت با حدود ۸۹ Mbit/s ✔
- clamp MSS در H3: تأخیر اولین اتصال ~۲۵۵ms → ۵۷–۶۸ms ✔
- `connect -split ir` / `-rules-file`: دامنهٔ direct مستقیم و بقیه با `warp=on` ✔
- `report` روی شبکهٔ واقعی ✔

> این تست‌ها فقط درستی پیاده‌سازی را نشان می‌دهند؛ **کارایی ضد DPI باید روی اپراتورهای ایران** (همراه اول، ایرانسل، مخابرات، شاتل، رایتل، …) با `scan` سنجیده شود و کاتالوگ بر اساس نتایج تنظیم گردد.

---

## ۱۰. امنیت و حریم خصوصی

- `account.json` با مجوز `0600` و ذخیرهٔ اتمیک. در موبایل توصیه می‌شود فایل با Android Keystore / iOS Keychain رمز شود (مرحلهٔ UI).
- MASQUE: گواهی کلاینت کوتاه‌عمر (۲۴ ساعت) و **pin کلید عمومی سرور** دریافت‌شده هنگام enroll (به‌جای اعتماد به CA).
- API WARP: اعتبارسنجی کامل گواهی با روت‌های سیستم.
- سوکتی که protect نشود استفاده نمی‌شود (نشت ترافیک یا حلقه رخ نمی‌دهد).
- موتور روت فقط بستهٔ endpoint تونل را می‌بیند و قانون‌ها با `bypass` تعریف شده‌اند.
- `Account()` در API موبایل کلید و توکن را برنمی‌گرداند.

---

## ۱۱. محدودیت‌های شناخته‌شده و گام‌های بعدی

انجام‌شده در مرحلهٔ ۲: مسیریابی انتخابی، به‌روزرسانی امضاشده، رفع تأخیر H3 با clamp MSS، گزارش عیب‌یابی، تست‌های CLI.

انجام‌شده در مرحلهٔ ۳: اپ Android در `android/` (Compose، Material 3، فارسی RTL، وزیرمتن، تم روشن/تیره، انگلیسی). شامل VpnService با protect و fd TUN، `tunRoutes`، per-app، اسکن زنده، Quick Settings، VPN همیشه‌روشن، ورود بستهٔ امضاشده و عیب‌یابی. ساخت، lint بدون خطا و R8 بررسی شده‌اند، اما **اجرا روی دستگاه واقعی هنوز آزموده نشده است.**

1. **اپ Android**: آزمون روی دستگاه و اپراتورهای ایران، رمزگذاری `account.json` با Android Keystore، ارتقا به AGP 9 و Compose BOM جدید.
2. split بر اساس دامنه در حالت TUN (نیازمند DNS داخلی یا per-app) — فعلاً فقط قوانین IP در TUN.
3. iOS: کد Network Extension و یافتن fd رابط utun در front-end.
4. Windows: نصب wintun و پیکربندی مسیرها در front-end؛ موتور روت با WinDivert نیازمند باینری winws2.
5. پشتیبانی از ECH و ClientHello با اثرانگشت مرورگر (uTLS-مانند) برای H2 — بررسی شود.
6. ساخت xcframework و dll ویندوز (aar ساخته شد) (نیازمند gomobile/NDK و mingw) و اجرای واقعی `rawengine` با nfqws2.

---

## ۱۲. مجوز

- هستهٔ رهیاب: انتخاب مجوز با صاحب محصول (کد کاملاً clean-room است و با هر مجوزی، از جمله اختصاصی، سازگار است؛ فقط شرایط MIT/BSD/Apache وابستگی‌ها در `NOTICE` رعایت شود).
- فهرست کامل وابستگی‌ها و منشأ blobها: [`NOTICE`](../NOTICE).
