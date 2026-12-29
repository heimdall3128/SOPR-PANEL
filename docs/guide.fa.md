[English](guide.md) | [فارسی](guide.fa.md) | [صفحه‌ی پروژه](../README.fa.md)

<div dir="rtl">

# راهنما

## گواهی و دامنه

در پنل، صفحه‌ی **دامنه و SSL** را باز کنید. پنل، پنل نمایندگی، لینک اشتراک و ربات فروش هر کدام می‌توانند دامنه‌ی خودشان را داشته باشند.

1. رکورد `A` دامنه را به IP سرور وصل کنید. اگر دامنه روی کلودفلر است، موقع گرفتن گواهی پروکسی را خاموش کنید.
2. پورت `80` باید آزاد باشد یا دست nginx باشد.
3. دامنه را وارد کنید و دکمه را بزنید. اگر گواهی صادر نشود، همان صفحه دلیلش را می‌گوید.

گواهی‌ها خودکار تمدید می‌شوند. نصب‌کننده و منوی `over-panel` هم می‌توانند از Let's Encrypt گواهی بگیرند و آن را در `/root/cert/<domain>/` می‌گذارند.

گرفتن گواهی به صورت دستی:

</div>

```sh
apt-get install certbot -y
certbot certonly --standalone --agree-tos --register-unsafely-without-email -d example.com
```

<div dir="rtl">

## نصب یک نسخه‌ی مشخص

</div>

```sh
bash <(curl -Ls https://raw.githubusercontent.com/heimdall3128/SOPR-PANEL/main/install.sh) v1.5.0
```

<div dir="rtl">

کاربرها و تنظیمات حفظ می‌شوند. نام مخزن بسته‌های پایه در [فایل وابستگی](https://github.com/heimdall3128/SOPR-PANEL/blob/main/docs/base-repository.txt) است.

## گذاشتن nginx جلوی پنل

</div>

```nginx
location / {
    proxy_set_header Host $http_host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header Range $http_range;
    proxy_set_header If-Range $http_if_range;
    proxy_redirect off;
    proxy_pass http://127.0.0.1:2053;
}
```

<div dir="rtl">

پورت پنل خودتان را بگذارید. برای لینک اشتراک زیر `/sub`، همین بلوک را با `location /sub` تکرار کنید و مسیر را در تنظیمات پنل هم همان بگذارید.

## سرویس‌ها

| دستور | چه چیزی را نشان می‌دهد |
| :-- | :-- |
| `systemctl status over-panel` | خود پنل |
| `systemctl status overpanel-online-api` | وضعیت آنلاین، پنل نمایندگی و API |
| `systemctl status overpanel-direct-watch.timer` | تعمیر تانل‌های مستقیم، هر سه دقیقه |
| `systemctl status overpanel-iplimit.timer` | محدودیت IP |

## سیستم‌عامل

اوبونتو ۲۰.۰۴، ۲۲.۰۴ و ۲۴.۰۴ و دبیان ۱۱ و ۱۲ روی amd64. برای arm64 هنوز بسته‌ای نیست.

</div>
