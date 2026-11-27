# Rahyab Core (رهیاب)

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
make android ios         # نیاز به gomobile
make windows-dll linux-so
```

## مجوز

کد clean-room است (بدون کد Zarp). وابستگی‌ها و blobهای zapret2 (MIT) در [`NOTICE`](NOTICE) فهرست شده‌اند. پروژه وابسته به Cloudflare نیست.
