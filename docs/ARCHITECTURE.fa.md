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
| `netx` | `Dialer` با `Protector` (معادل `VpnService.protect`) و bind به interface (Linux `SO_BINDTODEVICE`، macOS `IP_BOUND_IF`، Windows `IP_UNICAST_IF`) | اگر protect شکست بخورد سوکت استفاده **نمی‌شود** (جلوگیری از حلقهٔ VPN) |
| `warp` | کلاینت API (ثبت دستگاه، enroll کلید P-256 برای MASQUE، کلید Curve25519 برای WG، لایسنس WARP+)، ذخیرهٔ اتمیک حساب، فهرست endpointها و `Rotator`، `DialMasque` (H3/H2)، `ProbeWireGuard` (ساخت handshake initiation بدون wireguard-go) | IPهای جایگزین API در صورت مسدود بودن DNS؛ desync روی TLS خود API هم قابل اعمال است |
| `tunnel` | پمپ بستهٔ MASQUE با reconnect و backoff، WireGuard با `NoiseBind` (decoy قبل از هر initiation، بایت‌های reserved)، `SharedDevice` (تعویض تونل بدون بستن TUN)، SOCKS5 (CONNECT + UDP ASSOCIATE + احراز هویت)، `TUNFromFD` و `CreateTUN` | |
| `strategy` | مدل استراتژی، فرمت متنی، import آرگومان‌های zapret2، کاتالوگ داخلی (`catalog_ir.txt`)، `Select`/`Rank` بر اساس توانایی | |
| `caps` | تشخیص: TTL در TCP/UDP، OOB، روت/ادمین، وجود `nfqws2`/`winws2` و nft/iptables | |
| `rawengine` | اجرای موتور zapret2 **فقط برای endpoint تونل** (قانون nft محدود به همان IP/پورت، حذف خودکار) | باینری جدا اجرا می‌شود، لینک نمی‌شود |
| `probe` | `CheckTrace` و `Store` (امتیازدهی: تأخیر، تأیید دوباره، شکست‌های پیاپی، قدمت نتیجه) | |
| `engine` | API سطح بالا: حساب، اسکن، اتصال، پایش سلامت و failover | |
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

- **auto**: کاندیداها به ترتیب امتحان می‌شوند تا یکی وصل شود.
- **MASQUE**: reconnect خودکار با backoff نمایی (حداکثر ۳۰ ثانیه)؛ در تلاش‌های زوج endpoint عوض می‌شود. `tls: access denied` یعنی کلید باطل شده → پاک‌کردن پروفایل و ثبت مجدد.
- **پایش سلامت** (پیش‌فرض هر ۱۵ ثانیه): MASQUE متوقف شده، یا WG بدون هندشیک بیش از ۳.۵ دقیقه → **failover** به استراتژی بعدی (اول امتحان‌نشده‌ها، بعد بقیه، در آخر همان استراتژی).
- **SharedDevice**: در حالت TUN، fd سیستم‌عامل یک بار باز می‌شود و هر تونل جدید یک `Handle` می‌گیرد؛ تعویض استراتژی بدون بستن VPN سیستم‌عامل انجام می‌شود. چون آدرس IP رابط در MASQUE و WG متفاوت است، در حالت TUN فقط استراتژی‌هایی با همان آدرس‌ها مجازند (`Transports` را مطابق آدرس‌های TUN بدهید). در حالت SOCKS برای هر تونل netstack تازه ساخته و upstream سرور SOCKS به‌صورت اتمیک عوض می‌شود.

---

## ۶. یکپارچه‌سازی با سکوها

### Android
```kotlin
val core = Mobile.newCore(filesDir.path, "cell:" + operatorId, customText,
    object : Protector { override fun protect(fd: Long) = vpnService.protect(fd.toInt()) },
    callback)
core.register("all")                                  // بعد از پذیرش ToS
val addrs = JSONArray(core.addresses("masque"))       // 172.16.0.2 , 2606:...
val pfd = Builder().setMtu(1280).addAddress(addrs[0], 32).addRoute("0.0.0.0", 0)
    .addRoute("::", 0).addDnsServer("1.1.1.1").addDisallowedApplication(packageName).establish()
core.startTUN(pfd.detachFd().toLong(), "auto", "masque-h3,masque-h2")
```
- سوکت‌های تونل با `Protector` از VPN مستثنا می‌شوند؛ بدون آن حلقه ایجاد می‌شود.
- شناسهٔ شبکه را از `ConnectivityManager` بسازید (Wi-Fi SSID/BSSID هش‌شده، یا MCC-MNC اپراتور) و با `setNetwork` به‌روز کنید.
- اسکن را در `Dispatchers.IO` اجرا کنید؛ در حین VPN فعال دیگر، `no_record: true` بدهید.

### iOS / macOS
- در `NEPacketTunnelProvider`: fd رابط utun را پیدا کنید (روش متداول: جستجوی fd با `getsockopt(UTUN_OPT_IFNAME)`) و به `StartTUN` بدهید. سوکت‌های Network Extension خودبه‌خود از تونل مستثنا هستند (`Protector = nil`).
- محدودیت حافظهٔ ۵۰ مگابایتی Extension: حالت TUN را ترجیح دهید (netstack در مسیر داده نیست).

### Windows / Linux دسکتاپ
- `cbridge` → `rahyab.dll`/`librahyab.so` با رابط JSON:
```c
char* r = RahyabInvoke("{\"method\":\"init\",\"params\":{\"data_dir\":\"C:/Users/u/AppData/Roaming/Rahyab\",\"network_id\":\"home\"}}");
RahyabFree(r);
r = RahyabInvoke("{\"method\":\"start_socks\",\"params\":{\"addr\":\"127.0.0.1:1080\",\"strategy\":\"auto\"}}");
// رویدادها: حلقه روی RahyabNextEvent(500)
```
متدها: `init, version, caps, strategies, account, set_network, register, license, addresses, scan, cancel_scan, start_socks, start_tun, stop, status, results`.
- حالت TUN دسکتاپ: `tunnel.CreateTUN` (Windows: wintun.dll + ادمین) و پیکربندی آدرس/مسیر توسط front-end؛ سوکت‌های تونل را با `Interface` به کارت شبکهٔ فیزیکی bind کنید.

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
```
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
| `rawengine`, `strategy`, `probe`, `mobile`, `netx` | تولید آرگومان/قوانین nft، import zapret2، رتبه‌بندی، API موبایل، protect سوکت |

همه با `-race` تمیز هستند.

### تست روی Cloudflare واقعی (از سندباکس توسعه، شبکهٔ بدون سانسور)
- ثبت دستگاه MASQUE و WireGuard ✔
- `h3-*` (decoy QUIC با SNI ایرانی/گوگل، TTL=4)، `h2-*` (tlsrec، split، fragment، OOB)، `wg-*` (rnd/DNS/STUN) → `warp=on` ✔
- اتصال SOCKS5 + curl: `warp=on`، دانلود ۱۰ مگابایت با حدود ۸۹ Mbit/s ✔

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

1. **UI** (مرحلهٔ بعد) — Android ابتدا: صفحهٔ پذیرش ToS، اسکن با نمایش زنده، انتخاب دستی، per-app proxy، کاشی Quick Settings.
2. **مسیریابی انتخابی** (سایت‌های داخلی مستقیم / GeoIP ایران) — در front-end با `addRoute`/`excludeRoute` یا در SOCKS با قوانین.
3. **به‌روزرسانی امضاشدهٔ کاتالوگ از راه دور** — فرمت متنی برای این کار طراحی شده؛ امضای Ed25519 و کانال توزیع باید اضافه شود.
4. در H3، چند صد میلی‌ثانیهٔ اول اتصال تا افزایش MTU مسیر QUIC (PMTUD) بسته‌های ۱۲۸۰ بایتی با ICMP «packet too big» برمی‌گردند (همان رفتار usque). یک bug بن‌بست در این مسیر رفع شده؛ بهینه‌سازی بیشتر (مثلاً clamp کردن MSS) در برنامه است.
5. iOS: کد Network Extension و یافتن fd رابط utun در front-end.
6. Windows: نصب wintun و پیکربندی مسیرها در front-end؛ موتور روت با WinDivert نیازمند باینری winws2.
7. پشتیبانی از ECH و ClientHello با اثرانگشت مرورگر (uTLS-مانند) برای H2 — بررسی شود.

---

## ۱۲. مجوز

- هستهٔ رهیاب: انتخاب مجوز با صاحب محصول (کد کاملاً clean-room است و با هر مجوزی، از جمله اختصاصی، سازگار است؛ فقط شرایط MIT/BSD/Apache وابستگی‌ها در `NOTICE` رعایت شود).
- فهرست کامل وابستگی‌ها و منشأ blobها: [`NOTICE`](../NOTICE).
