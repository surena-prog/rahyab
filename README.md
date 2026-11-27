# Rahyab Core (رهیاب)

[![CI](../../actions/workflows/ci.yml/badge.svg)](../../actions/workflows/ci.yml) [![Release](../../actions/workflows/release.yml/badge.svg)](../../actions/workflows/release.yml)

هستهٔ چندسکویی Go برای اتصال به **Cloudflare WARP** (MASQUE روی HTTP/3 و HTTP/2، و WireGuard) با **روش‌های ضد DPI** به سبک zapret2، طراحی‌شده برای شبکه‌های ایران.

- بدون روت: decoyهای QUIC/UDP (با TTL اختیاری)، split / disorder / tlsrec / chunk / delay / OOB روی ClientHello، decoyهای WireGuard (شبیه AmneziaWG)
- با روت/ادمین: موتور zapret2 (nfqws2 / winws2) فقط برای endpoint تونل
- اسکن داخل برنامه (netstack) با راستی‌آزمایی `warp=on`، یادگیری به ازای هر شبکه، failover خودکار
- خروجی‌ها: Android `.aar`، iOS/macOS `.xcframework`، Windows `.dll`، Linux `.so`، CLI

📐 معماری کامل: [`docs/ARCHITECTURE.fa.md`](docs/ARCHITECTURE.fa.md)

## شروع سریع (CLI)

```bash
go build -o rahyab ./cmd/rahyab
./rahyab caps
./rahyab register --accept-tos          # شرایط WARP را بخوانید: https://www.cloudflare.com/application/terms/
./rahyab -network mci scan -quick
./rahyab -network mci connect           # SOCKS5 روی 127.0.0.1:1080
curl --socks5-hostname 127.0.0.1:1080 https://www.cloudflare.com/cdn-cgi/trace
./rahyab connect -split ir              # سایت‌های ایرانی مستقیم
./rahyab report                         # عیب‌یابی شبکه (DNS مسموم، reset، QUIC، WG)
./rahyab -update-key <pub> update -file bundle.json   # کاتالوگ امضاشده
```

## ساختار

```
cmd/rahyab   CLI                       engine     API سطح بالا (اسکن/اتصال/failover)
mobile       API برای gomobile          cbridge    کتابخانهٔ C (JSON)
warp         API و حساب WARP، MASQUE    tunnel     MASQUE pump، WireGuard، SOCKS5، TUN
strategy     استراتژی‌ها و کاتالوگ       desync     روش‌های ضد DPI بدون روت
tlsx quicx blobs  ابزار پروتکل           caps rawengine  توانایی دستگاه و موتور روت
probe        trace و امتیازدهی           netx       protect سوکت / bind به interface
routing      split routing و GeoIP ایران update     بستهٔ امضاشدهٔ Ed25519
```

## ساخت و تست

```bash
make test race vet       # تست‌ها (شامل سرورهای MASQUE و WireGuard محلی)
make cli-all             # CLI برای linux/windows/darwin
make android ios         # نیاز به gomobile (برای اپ: بخش Android پایین)
make windows-dll linux-so
```

## اپ Android

کد در [`android/`](android/) است: Kotlin + Jetpack Compose، Material 3، فارسی راست‌به‌چپ با فونت وزیرمتن، انگلیسی به‌عنوان زبان دوم، تم روشن/تیره/سیستم.

صفحه‌ها: خانه (دکمهٔ اتصال «ختم»، آمار زنده، انتخاب پروتکل)، روش‌ها (اسکن زنده، تست تکی، روش‌های سفارشی)، تنظیمات، مسیریابی انتخابی، برنامه‌ها (per-app)، عیب‌یابی، معرفی اولیه و شرایط استفاده، دربارهٔ برنامه. کاشی Quick Settings و VPN همیشه‌روشن هم پشتیبانی می‌شوند.

پیش‌نیاز: JDK 17، Android SDK 36 (build-tools 36)، NDK r27+، Go و gomobile.

```bash
make android                              # dist/rahyab.aar (هم‌ترازی ۱۶KB برای Android 15+)
cp dist/rahyab.aar android/app/libs/
cd android
echo "sdk.dir=$ANDROID_HOME" > local.properties
./gradlew assembleDebug lintDebug          # app/build/outputs/apk/debug/app-<abi>-debug.apk
./gradlew assembleRelease                 # نیازمند تنظیمات امضا (پایین)
```

تنظیمات انتشار در `~/.gradle/gradle.properties` یا CI (نه در مخزن):

```properties
rahyab.keystore=/path/release.jks
rahyab.keystorePassword=...
rahyab.keyAlias=rahyab
rahyab.keyPassword=...
rahyab.updateKeys=<کلید عمومی Ed25519 به base64>   # خروجی: rahyab keygen
rahyab.updateUrls=https://mirror1/bundle.json,https://mirror2/bundle.json
```

خروجی: APK جداگانه برای arm64-v8a، armeabi-v7a و x86_64 به‌همراه یک APK جامع. minSdk 24 و targetSdk 36. سرویس VPN روی Android 14+ نوع `systemExempted` را امتحان می‌کند و اگر رد شد به `specialUse` برمی‌گردد. برای انتشار در Play باید توضیح specialUse را در کنسول ثبت کنید. کلیدهای WARP از پشتیبان‌گیری ابری و انتقال دستگاه مستثنا هستند.

## CI و انتشار

همهٔ خروجی‌ها با GitHub Actions ساخته می‌شوند. هر push و Pull Request تست و APK دیباگ می‌سازد. با push یک تگ `v*`، همهٔ خروجی‌ها (APK، AAB، aar، CLI، dll، so و xcframework) در Releases منتشر می‌شوند. تنظیم امضا و کلیدها: [`docs/RELEASING.md`](docs/RELEASING.md).

## مجوز

رهیاب نرم‌افزار آزاد است و تحت **GNU GPL نسخهٔ ۳ یا بالاتر** (`GPL-3.0-or-later`) منتشر می‌شود. متن کامل در [`LICENSE`](LICENSE) است.

- هر کس نسخهٔ تغییریافتهٔ رهیاب را منتشر کند یا هسته را در برنامهٔ خودش به کار ببرد (aar، dll، so، xcframework)، باید کد منبع کامل همان نسخه را هم تحت GPL در اختیار کاربران بگذارد.
- کد clean-room است و از Zarp کدی کپی نشده. وابستگی‌ها (MIT، BSD، Apache-2.0) و فونت وزیرمتن (OFL) با GPLv3 سازگارند. فهرست کامل در [`NOTICE`](NOTICE) و متن مجوزها در [`THIRD_PARTY_LICENSES.txt`](THIRD_PARTY_LICENSES.txt) است.
- اگر وابستگی Go اضافه یا به‌روز شد، `scripts/third-party-licenses.sh` را اجرا کنید. CI قدیمی بودن این فایل و نبودن سرآیند SPDX را می‌گیرد.
- پروژه وابسته به Cloudflare نیست.
