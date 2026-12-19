# smartgre – راهنمای سریع (فارسی)

تانل هوشمند چندمسیره بین دو سرور. هر ترافیک IP (TCP/UDP/ICMP) از طریق حداکثر شش مسیر هم‌زمان
(IPv4/IPv6 × ‏GRE پروتکل 47 / UDP / TCP) می‌رود. مدیریت کامل با دستور `sgre` انجام می‌شود؛
دیگر لازم نیست iptables یا اتصال‌ها را دستی بزنید.

## نصب (روی هر دو سرور)
```bash
git clone <آدرس مخزن private شما> smartgre && cd smartgre
sudo bash install.sh
```
- روی سرور اول (gateway) ویزارد چند سؤال می‌پرسد و در آخر یک **token** می‌دهد.
- روی سرور دوم (exit): `sudo bash install.sh --yes` و بعد `sudo sgre import sgre1:...` (فقط IPهای خودش را می‌پرسد).
- اگر قبلاً سرویس را دستی ساخته‌اید، نصب‌کننده تنظیمات `smartgre.service` قدیمی را خودکار می‌خواند و **تانل در حال کار را ری‌استارت نمی‌کند**.

## کارهای روزمره
```bash
sgre                      # منوی کامل
sgre status               # وضعیت هر مسیر، سرعت لحظه‌ای، مجموع ترافیک
sgre fw list              # لیست پورت‌های فوروارد
sgre fw add france both 15443 10.99.0.2 37806     # اضافه کردن پورت (tcp/udp/both)
sgre fw toggle france     # روشن/خاموش
sgre fw del france        # حذف
sgre fw import            # تحویل گرفتن قوانین دستی iptables قبلی (قبلش از قوانین بکاپ می‌گیرد)
sgre traffic              # حجم کل، اوج و p95 در ۱ ساعت، ۲۴ ساعت و ۷ روز
sgre test mtu             # اندازه‌گیری MTU واقعی مسیر و پیشنهاد MTU تانل
sgre doctor               # بررسی سلامت همه‌چیز
sgre set MODE split       # تغییر تنظیمات (بعدش sgre restart)
```

## مهم
- ری‌استارت دیمن اتصال‌های جاری را چند ثانیه قطع می‌کند؛ `sgre restart` را در ساعت کم‌ترافیک بزنید. به‌روزرسانی (`sgre update`) هرگز خودش ری‌استارت نمی‌کند.
- قوانین فوروارد با ری‌بوت خودکار برمی‌گردند (`smartgre-fw.service`).
- `PATHS`، `PORT` و `MTU` باید روی هر دو سرور یکی باشند؛ با `sgre token` و `sgre import` هماهنگ می‌مانند.
- پورت UDP/TCP تانل را باز کنید و GRE (پروتکل 47) را در فایروال هر دو سرور اجازه بدهید.
- **هنوز رمزنگاری و احراز هویت وجود ندارد.** ترافیک حساس را بدون لایه‌ی امنیتی دیگر نفرستید.

## ساخت مخزن private در گیت‌هاب
```bash
gh auth login              # یک‌بار
bash publish-github.sh smartgre
```
یا بدون gh: `export GITHUB_TOKEN=...` (دسترسی repo) و همان `bash publish-github.sh smartgre`.
