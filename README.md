# Rahyab Core (رهیاب)

[![CI](../../actions/workflows/ci.yml/badge.svg)](../../actions/workflows/ci.yml) [![Release](../../actions/workflows/release.yml/badge.svg)](../../actions/workflows/release.yml)

هستهٔ چندسکویی Go برای اتصال به **Cloudflare WARP** (MASQUE روی HTTP/3 و HTTP/2، و WireGuard) با **روش‌های ضد DPI** به سبک zapret2، طراحی‌شده برای شبکه‌های ایران.

- بدون روت: decoyهای QUIC/UDP (با TTL اختیاری)، split / disorder / tlsrec / chunk / delay / OOB روی ClientHello، decoyهای WireGuard (شبیه AmneziaWG)
- با روت/ادمین: موتور zapret2 (nfqws2 / winws2) فقط برای endpoint تونل
- اسکن داخل برنامه (netstack) با راستی‌آزمایی `warp=on`، یادگیری به ازای هر شبکه، failover خودکار
- خروجی‌ها: Android `.aar`، iOS/macOS `.xcframework`، Windows `.dll`، Linux `.so`، CLI
- اپ‌ها: Android (Kotlin/Compose) و Windows (Wails)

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
mkdir -p android/app/libs && cp dist/rahyab.aar android/app/libs/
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

## اپ Windows

کد در [`desktop/`](desktop/) است: Go + [Wails v3](https://wails.io) (WebView2) با رابط Svelte به سبک Windows 11 (Mica)، فارسی راست‌به‌چپ با وزیرمتن، انگلیسی، تم روشن/تیره، آیکون کنار ساعت و اجرا هنگام ورود به ویندوز. نصب‌کننده حدود ۹ مگابایت است و به دسترسی مدیر نیاز ندارد.

- **حالت پروکسی سیستم (پیش‌فرض، بدون مدیر):** هسته SOCKS5 اجرا می‌کند، برنامه یک پروکسی HTTP و فایل PAC روی `127.0.0.1` می‌سازد و آن را در تنظیمات اینترنت کاربر (HKCU) می‌گذارد. تنظیمات قبلی کاربر ذخیره می‌شود و هنگام قطع، خروج، خروج از حساب ویندوز و حتی بعد از کرش (در اجرای بعدی) دقیقاً برمی‌گردد. سایت‌های `.ir` در حالت «ایران مستقیم» از پروکسی رد نمی‌شوند.
- **حالت تونل کامل (TUN، اختیاری):** برای همهٔ برنامه‌ها، بازی‌ها و UDP. سرویس کوچک `rahyab-tun.exe` فقط **یک بار** با تأیید UAC به‌صورت یک Scheduled Task در `%ProgramFiles%\Rahyab\tun` نصب می‌شود؛ آداپتور Wintun را می‌سازد و بسته‌ها را از راه یک named pipe مخصوص همان کاربر به برنامه می‌دهد. خود موتور با دسترسی عادی اجرا می‌شود.
- برنامه ابزارهای ناسازگار (GoodbyeDPI، zapret/winws، VPNهای دیگر و…) را تشخیص می‌دهد و فقط هشدار می‌دهد.
- همهٔ رویدادها در `%APPDATA%\Rahyab\rahyab.log` هم ذخیره می‌شوند (در لینوکس `~/.config/Rahyab/` و در macOS `~/Library/Application Support/Rahyab/`). برای گزارش مشکل، از صفحهٔ «گزارش رویدادها» دکمهٔ «نمایش فایل گزارش» را بزنید و فایل را بفرستید.

```bash
cd desktop/frontend && npm ci && npm run dev    # پیش‌نمایش رابط در مرورگر با داده‌های ساختگی (?state=connected&lang=en&theme=dark)
desktop/packaging/windows/build.sh 0.2.0 amd64 arm64   # روی لینوکس: exe، نصب‌کنندهٔ NSIS و نسخهٔ portable در dist/windows
```

## اپ Linux

همان کد `desktop/` با WebKitGTK (‏`-tags gtk3`؛ Ubuntu 22.04+، Debian 12+، Fedora 37+). خروجی‌ها: بستهٔ **deb**، **AppImage** (WebKitGTK سیستم را استفاده می‌کند و آن را با خود نمی‌آورد) و **tar.gz**؛ برای amd64 و arm64.

- **پروکسی سیستم (پیش‌فرض، بدون رمز):** تنظیمات پروکسی GNOME (و میزکارهای مبتنی بر آن مثل Cinnamon و Budgie، از راه `gsettings`) و KDE Plasma (‏`kioslaverc`) روی PAC رهیاب گذاشته می‌شود و مثل ویندوز بعد از قطع، خروج یا کرش دقیقاً برمی‌گردد؛ اگر کاربر در این فاصله تنظیمات را عوض کرده باشد، دست نمی‌خورد.
- **تونل کامل (TUN):** با بستهٔ **deb** همه‌چیز موقع نصب انجام می‌شود: helper در `/usr/libexec/rahyab/` برای گروه `rahyab` ساخته می‌شود و کاربر نصب‌کننده عضو این گروه می‌شود؛ از ورود بعدی به سیستم، TUN بدون هیچ رمزی کار می‌کند. برای AppImage و tar.gz (یا کاربری که عضو گروه نیست) فقط **یک بار** رمز با پنجرهٔ `pkexec` پرسیده می‌شود. helper کوچک (`rahyab-tun`، استاتیک) در `/usr/local/lib/rahyab/` با مالک root، قابل اجرا فقط برای گروه همان کاربر و تنها با قابلیت `CAP_NET_ADMIN` نصب می‌شود (بدون setuid و بدون root دائمی). هنگام اتصال، helper آداپتور `rahyab0`، آدرس‌ها، مسیرها (با `ip -batch`) و DNS (با systemd-resolved) را تنظیم می‌کند و **خودِ file descriptor آداپتور** را از راه یک unix socket به برنامه می‌دهد؛ پس هیچ بسته‌ای از helper رد نمی‌شود و GSO کرنل هم فعال می‌ماند. با بسته‌شدن برنامه (حتی کرش)، helper DNS را برمی‌گرداند و آداپتور حذف می‌شود. سوکت‌های خود هسته با `SO_BINDTODEVICE` به کارت شبکهٔ فیزیکی بسته می‌شوند (کرنل ۵.۷+). helper فقط ابزارهای سیستمی را از مسیرهای متعلق به root اجرا می‌کند و `$PATH` را نادیده می‌گیرد. حذف بستهٔ deb هر دو نسخهٔ helper را پاک می‌کند.
- اگر systemd-resolved نباشد، هشدار در گزارش برنامه نمایش داده می‌شود (DNS را دستی روی 1.1.1.1 بگذارید).
- در این سندباکس آزموده شد: نصب helper، ساخت TUN توسط کاربر عادی، و اتصال واقعی WARP از راه TUN هم با MASQUE H3 و هم WireGuard (`warp=on`).

```bash
sudo apt install libgtk-3-dev libwebkit2gtk-4.1-dev   # یک بار
desktop/packaging/linux/build.sh 0.2.0                 # dist/linux: ‎.deb، ‎.AppImage، ‎.tar.gz (معماری همین دستگاه)
```

## اپ macOS

همان کد با WebKit سیستم؛ یک فایل **universal** (‏Apple Silicon و Intel) به‌صورت DMG و zip، macOS 12 به بالا. فعلاً **حالت پروکسی سیستم** (همهٔ سرویس‌های شبکهٔ فعال با `networksetup`، با همان ذخیره و بازگردانی) و اجرای خودکار هنگام ورود (LaunchAgent) پشتیبانی می‌شود؛ حالت TUN در مرحلهٔ بعد. برنامه امضای Apple ندارد (فقط ad-hoc): بار اول روی آن راست‌کلیک و Open را بزنید یا:

```bash
xattr -dr com.apple.quarantine /Applications/Rahyab.app
desktop/packaging/macos/build.sh 0.2.0     # فقط روی macOS (Xcode CLT): dist/macos
```

کد macOS روی لینوکس هم بدون cgo (با backend ‏purego در Wails) بررسی می‌شود: `GOOS=darwin CGO_ENABLED=0 go vet -tags production,purego ./...`.

## آزمایشگاه سانسور

[`scripts/censor-lab.sh`](scripts/censor-lab.sh) بدون روت (با user namespace) یک کلاینت، یک «دستگاه DPI» و یک سرور را در namespaceهای جدا می‌سازد و همهٔ روش‌های کاتالوگ را در برابر چند مدل فیلترینگ امتحان می‌کند: تطبیق SNI در هر بسته، همان با تزریق RST، بازسازی جریان TCP و خواندن اولین رکورد TLS، و دسته‌بندی جریان UDP با اولین بسته (QUIC با SNI رمزگشایی‌شده و دست‌دهی WireGuard). فاصلهٔ سرور هم شبیه‌سازی می‌شود تا بسته‌های TTL پایین به سرور نرسند. CI هم بررسی می‌کند که روش‌های کلیدی همچنان عبور کنند و هم اینکه اتصال بدون روش واقعاً مسدود شود. جدول نتیجه در خلاصهٔ اجرای CI می‌آید.

## CI و انتشار

همهٔ خروجی‌ها با GitHub Actions ساخته می‌شوند. هر push و Pull Request تست و APK دیباگ می‌سازد. با push یک تگ `v*`، همهٔ خروجی‌ها (APK، AAB، نصب‌کننده و نسخهٔ portable ویندوز، aar، CLI، dll، so و xcframework) در Releases منتشر می‌شوند. تنظیم امضا و کلیدها: [`docs/RELEASING.md`](docs/RELEASING.md).

## مجوز

رهیاب نرم‌افزار آزاد است و تحت **GNU GPL نسخهٔ ۳ یا بالاتر** (`GPL-3.0-or-later`) منتشر می‌شود. متن کامل در [`LICENSE`](LICENSE) است.

- هر کس نسخهٔ تغییریافتهٔ رهیاب را منتشر کند یا هسته را در برنامهٔ خودش به کار ببرد (aar، dll، so، xcframework)، باید کد منبع کامل همان نسخه را هم تحت GPL در اختیار کاربران بگذارد.
- کد clean-room است و از Zarp کدی کپی نشده. وابستگی‌ها (MIT، BSD، Apache-2.0) و فونت وزیرمتن (OFL) با GPLv3 سازگارند. فهرست کامل در [`NOTICE`](NOTICE) و متن مجوزها در [`THIRD_PARTY_LICENSES.txt`](THIRD_PARTY_LICENSES.txt) است.
- اگر وابستگی Go اضافه یا به‌روز شد، `scripts/third-party-licenses.sh` را اجرا کنید. CI قدیمی بودن این فایل و نبودن سرآیند SPDX را می‌گیرد.
- پروژه وابسته به Cloudflare نیست.
