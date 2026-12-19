# v2rayN-Veilway

نسخه سفارشی و پرتابل **v2rayN (8.0.6)** برای ویندوز با پشتیبانی بومی از پروتکل **Veilway** (دور زدن محدودیت UDP و DPI با تمام ترنسپورت‌های Veilway بدون نیاز به دسترسی Admin یا نصب درایور Wintun).

---

## تغییرات نسخه 1.2 (`v1.2` — Direct `veilway://sub/` Paste, Auto Clock Sync & Delay Tests Fix)

- **پشتیبانی مستقیم از پیست کردن لینک ساب رسمی موبایل Veilway (`veilway://sub/...` و `https://...#v1....`) با `Ctrl+V` داخل `v2rayN`**:
  - هسته `veilway-core.exe` (`v1.2.0`) به صورت خودکار دستگاه را ثبت (Enroll) کرده و در `binConfigs/veilway_vault.json` نگه می‌دارد (تا با پیست مجدد سهمیه دستگاه‌ها هدر نرود) و سرورها را به صورت پروتکل بومی و قابل ویرایش `Veilway` به لیست اضافه می‌کند.
  - پشتیبانی از Clean Cloudflare IP Fallback در DNS ایران برای دامنه‌های `*.trycloudflare.com`.
- **جبران خودکار اختلاف ساعت و تاریخ سیستم (`Clock Skew Auto-Sync`)**:
  - `veilway-core` قبل از ثبت ساب یا اتصال، ساعت واقعی شبکه را از هدر `Date` کلادفلر می‌گیرد و اختلاف ساعت/تاریخ ویندوز را به صورت خودکار برای احراز هویت Veilway و اعتبارسنجی گواهی TLS (در تمام حالت‌ها) جبران می‌کند.
- **رفع کامل مشکل تست دیلی و پینگ روی سرورهای Veilway**:
  - اصلاح `Ctrl+R` (Real Delay)، `Ctrl+P` (TCPing)، تست UDP، تست سرعت (`Ctrl+T`) و تست اتصال نوار پایین برای سرورهای `ECoreType.veilway` با انتظار هوشمند برای آماده شدن پورت و تایم‌اوت ۱۵ ثانیه‌ای مناسب شبکه ایران.

---

## تغییرات نسخه 1.1 (`v1.1` — Native Multi-Transport Veilway)

- **پروتکل بومی و قابل ویرایش `Veilway` در `v2rayN`** (به جای `Custom` فقط-خواندنی در نسخه V1):
  - امکان تغییر مستقیم **Address (آی‌پی سرور یا آی‌پی تمیز کلادفلر)**، **Port**، **Transport**، **SNI**، **HTTP Host**، **Path**، کلیدها (`Private Key`، `Server Public Key`، `Transport Public Key`، `Transport Secret`، `PSK`)، `Tunnel Address`، `MTU`، `DNS`، `Keepalive`، `HTTP/2`، `Shape`، `Cookie`، `Cert Pins`، `Self-Signed` و `Allow Insecure` در پنجره ویرایش سرور (`دبل‌کلیک` روی کانفیگ).
  - منوی اختصاصی **`Servers -> Add [Veilway] server`** برای ساخت دستی کانفیگ جدید.
  - پشتیبانی کامل از **Import با `Ctrl+V`** برای لینک‌های `vwg://` (و سازگاری کامل با لینک‌های نسخه V1) + **خروجی `Ctrl+C` / Share URI**.
  - پشتیبانی از **TCPing (`Ctrl+O`)**، **Real Delay (`Ctrl+R`)** و **Speedtest (`Ctrl+T`)** برای سرورهای Veilway.
- **هسته جدید چندپروتکله `veilway-core.exe` (`v1.1.0` — ساخته‌شده با Rust بر پایه `veilway-engine` / `veilway-transport` / `veilway-wg`)**:
  - پشتیبانی از **تمامی ۹ ترنسپورت Veilway**:
    - `wg-ws` (WireGuard-over-WebSocket Bridge + Clean Cloudflare IP)
    - `ws` (Native Veilway WebSocket over TLS)
    - `ws-plain` (Native Veilway Plain HTTP WebSocket + Cookie)
    - `udp` (Plain WireGuard UDP userspace)
    - `udp-obfs` (Veilway Obfuscated UDP)
    - `tls` (Veilway Direct TLS)
    - `fronted` (Veilway HTTP Fronted)
    - `fronted-shaped` (Veilway Shaped HTTP Fronted: `post-stream`, `get-stream`, `put-poll`, `get-poll`)
    - `faketls` (Veilway FakeTLS)
  - اجرای کامل در userspace (بدون نیاز به Run as Administrator یا Wintun) با پروکسی داخلی هم‌زمان SOCKS5 + HTTP.
  - کامپایل ایستا بدون نیاز به DLL اضافه در ویندوز ۶۴ بیتی.

---

## تفاوت نسخه‌ها

| نسخه | هسته Veilway | نحوه نمایش در v2rayN | ترنسپورت‌ها و قابلیت‌ها |
| --- | --- | --- | --- |
| **`V1`** | Go (`wireguard-go` + WS) | `Custom` (غیرقابل ویرایش مستقیم در فرم) | فقط `wg-ws` (WebSocket Bridge) |
| **`1.1`** | Rust (`veilway-engine` + `veilway-transport` + `veilway-wg`) | پروتکل بومی **`Veilway`** (تمام فیلدها از جمله IP و Transport قابل ویرایش) | تمام ۹ پروتکل: `wg-ws`, `ws`, `ws-plain`, `udp`, `udp-obfs`, `tls`, `fronted`, `fronted-shaped`, `faketls` |
| **`1.2`** | Rust `veilway-core v1.2.0` (ایستا بدون DLL) | پروتکل بومی **`Veilway`** + ایمپورت مستقیم ساب موبایل | پشتیبانی از `Ctrl+V` لینک ساب موبایل `veilway://sub/...`، جبران خودکار اختلاف ساعت/تاریخ ویندوز (Auth + TLS) و رفع کامل تست‌های دیلی (`Ctrl+R`, `Ctrl+P`, `UDP`, `Ctrl+T`) |

---

## ساختار فایل‌های مخزن

- `veilway-core-rust/` — سورس کامل هسته چندپروتکله `veilway-core` نسخه `1.2.0` (Rust: `main.rs`، `sub.rs`، `Cargo.toml`)
- `core-bin/veilway-core.exe` — فایل اجرایی کامپایل‌شده و ایستا (بدون نیاز به DLL) هسته `veilway-core v1.2.0` برای ویندوز ۶۴ بیتی
- `veilway-modified/` — فایل‌های تغییریافته روی هسته اصلی `veilway` (`veilway-engine`، `veilway-transport`، `veilway-wg` برای userspace tunnel و جبران اختلاف ساعت TLS)
- `v2rayN-modified/` — تمام ۲۱ فایل C# و AXAML تغییریافته و اضافه‌شده روی `v2rayN 8.0.6` (`VeilwayFmt.cs`، `SpeedtestService.cs`، `ConnectionHandler.cs`، `ConfigDbHandler.cs`، `AddServerWindow.axaml` و...)
- `patches/` — فایل‌های diff/patch کامل برای نسخه‌های `V1`، `1.1` و `1.2`
- `scripts/` — اسکریپت‌های کامل بیلد و کراس‌کامپایل ویندوز (`build-win64.sh`، `win64-boring.cmake`، `mingw-static-linker.sh`)
- `veilway-core-go/` — سورس هسته نسخه `V1` (Go)
- نسخه پرتابل کامل آماده اجرا برای ویندوز ۶۴ بیتی در بخش **[Releases](https://github.com/fastvpn98/v2rayN-Veilway/releases)** قرار دارد.
