# ساخت و انتشار با GitHub Actions

همهٔ خروجی‌ها روی GitHub ساخته می‌شوند و هیچ فایل ساخته‌شده‌ای (aar، apk، dll) در مخزن نگه داشته نمی‌شود.

| Workflow | کی اجرا می‌شود | چه می‌کند |
|---|---|---|
| `ci.yml` | push به `main` و هر Pull Request | `gofmt` و vet برای چهار سکو، تست، تست race، ساخت CLI؛ سپس aar، APK دیباگ arm64 و lint؛ آزمایشگاه سانسور (جدول در Summary)؛ اپ ویندوز: بررسی رابط، vet و تست، نصب‌کننده و نسخهٔ portable (Artifact) و تست روی windows-latest. APK دیباگ و گزارش lint تا ۱۴ روز در بخش Artifacts می‌مانند. |
| `release.yml` | push تگ `v*` | CLI برای linux/windows/darwin، `librahyab.so`، `rahyab.dll`، aar، APK برای هر معماری به‌همراه APK جامع، AAB (اگر امضا تنظیم شده باشد)، نصب‌کننده و نسخهٔ portable ویندوز برای amd64 و arm64، xcframework (آزمایشی) و `SHA256SUMS.txt`. همه در یک GitHub Release منتشر می‌شوند. |
| `release.yml` (دستی) | Actions ← Release ← Run workflow | همان ساخت، بدون انتشار. خروجی‌ها در Artifacts می‌مانند. |

## انتشار یک نسخه

```bash
git tag v0.1.0            # پیش‌انتشار: v0.2.0-beta.1
git push origin v0.1.0
```

`versionName` همان تگ است. `versionCode` خودکار ساخته می‌شود تا ترتیب نسخه‌ها رعایت شود: `0.2.0-beta.3` → 20003، `0.2.0` → 20099، `0.2.1` → 20199. تگ‌هایی که `-` دارند به‌عنوان pre-release منتشر می‌شوند.

## تنظیمات مخزن (Settings ← Secrets and variables ← Actions)

### Secrets (امضای اندروید)

| نام | مقدار |
|---|---|
| `ANDROID_KEYSTORE_BASE64` | محتوای keystore به base64 |
| `ANDROID_KEYSTORE_PASSWORD` | رمز keystore |
| `ANDROID_KEY_ALIAS` | alias کلید، مثلاً `rahyab` |
| `ANDROID_KEY_PASSWORD` | رمز کلید (اگر خالی باشد، رمز keystore استفاده می‌شود) |

ساخت keystore، فقط یک بار. **از آن نسخهٔ پشتیبان امن بگیرید.** اگر گم شود، کاربران دیگر نمی‌توانند برنامه را به‌روز کنند.

```bash
keytool -genkeypair -v -keystore release.jks -alias rahyab -keyalg RSA -keysize 4096 -validity 10000
base64 -w0 release.jks > release.jks.b64     # محتوای این فایل را در ANDROID_KEYSTORE_BASE64 بگذارید
```

اگر این Secrets تنظیم نشده باشند، APKها با یک **کلید آزمایشی موقت** امضا می‌شوند و پسوند `-testkey` در نامشان می‌آید. این APKها نصب می‌شوند، اما نسخه‌های بعدی نمی‌توانند رویشان نصب شوند و باید اول برنامه را حذف کرد. پس فقط برای تست مناسب‌اند.

### Variables (به‌روزرسانی امضاشدهٔ کاتالوگ)

| نام | مقدار |
|---|---|
| `RAHYAB_UPDATE_KEYS` | کلید(های) عمومی Ed25519 که با کاما جدا می‌شوند. خروجی `rahyab keygen` |
| `RAHYAB_UPDATE_URLS` | آدرس آینه‌های `bundle.json` که با کاما جدا می‌شوند |

کلید **خصوصی** امضا نباید در GitHub قرار بگیرد. بسته‌ها را روی سیستم خودتان با `rahyab sign` امضا کنید.

## ساخت محلی (اختیاری)

```bash
make vet test race                         # هسته
make android && mkdir -p android/app/libs && cp dist/rahyab.aar android/app/libs/
cd android && ./gradlew assembleDebug      # نیاز: JDK 17، Android SDK 36، NDK r27
```

## نکته‌ها

- اپ ویندوز کاملاً روی لینوکس ساخته می‌شود (`desktop/packaging/windows/build.sh`): Go بدون cgo، منابع exe با `desktop/cmd/mksyso` و نصب‌کننده با NSIS. `wintun.dll` با هش ثابت دانلود و بررسی می‌شود. exeها هنوز امضای Authenticode ندارند، پس SmartScreen در اولین اجرا هشدار می‌دهد.

- نسخهٔ gomobile همان نسخه‌ای است که در `go.mod` ثبت شده (`internal/tools/tools.go`). برای ارتقا: `go get golang.org/x/mobile@latest && go mod tidy`.
- Dependabot هر هفته برای Go و Gradle و هر ماه برای Actions، Pull Request به‌روزرسانی باز می‌کند. ارتقای اصلی AGP (نسخهٔ 9) عمداً کنار گذاشته شده چون به Gradle 9 و مهاجرت نیاز دارد.
- ساخت xcframework روی macOS آزمایشی است (`continue-on-error`) و اگر شکست بخورد، انتشار را متوقف نمی‌کند.
