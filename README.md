# v2rayN-Veilway

نسخه سفارشی و پرتابل **v2rayN (8.0.6)** برای ویندوز با پشتیبانی بومی از پروتکل **Veilway** (دور زدن محدودیت UDP و DPI با تمام ترنسپورت‌های Veilway بدون نیاز به دسترسی Admin یا نصب درایور Wintun).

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

| نسخه | هسته Veilway | نحوه نمایش در v2rayN | ترنسپورت‌های پشتیبانی‌شده |
| --- | --- | --- | --- |
| **`V1`** | Go (`wireguard-go` + WS) | `Custom` (غیرقابل ویرایش مستقیم در فرم) | فقط `wg-ws` (WebSocket Bridge) |
| **`1.1`** | Rust (`veilway-engine` + `veilway-transport` + `veilway-wg`) | پروتکل بومی **`Veilway`** (تمام فیلدها از جمله IP و Transport قابل ویرایش) | تمام ۹ پروتکل: `wg-ws`, `ws`, `ws-plain`, `udp`, `udp-obfs`, `tls`, `fronted`, `fronted-shaped`, `faketls` |

---

## ساختار فایل‌های مخزن

- `veilway-core-rust/` — سورس هسته چندپروتکله `veilway-core` نسخه `1.1` (Rust)
- `veilway-core-go/` — سورس هسته نسخه `V1` (Go)
- `patches/v2rayN-v1.1.patch` + `patches/VeilwayFmt.cs` + `patches/VeilwayFmtTests.cs` — تغییرات کامل روی `v2rayN 8.0.6` برای پروتکل بومی `Veilway`
- `patches/veilway-engine-v1.1.patch` — اضافه کردن `Tunnel::start_direct` روی `veilway-engine`
- نسخه پرتابل آماده اجرا برای ویندوز ۶۴ بیتی در بخش **[Releases](https://github.com/fastvpn98/v2rayN-Veilway/releases)** قرار دارد.
