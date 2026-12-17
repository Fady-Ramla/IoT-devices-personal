# SecureIoT — Separate Mininet Demos

شغّلي topology أولًا. من موجه `mininet>`، شغّلي أي سيناريو مستقل بالأمر التالي، مع استبدال اسم الملف:

```text
source ./demos/<demo-file>.mn
```

## السيناريوهات

1. `demo_01_employee_to_server.mn` — `h21` إلى VIP `10.10.20.100:5000` ثم backend `h2`.
2. `demo_02_employee_to_employee.mn` — ping من `h21` إلى `h22`.
3. `demo_03_long_active_requests.mn` — خمسة اتصالات TCP خاملة من `h21` إلى VIP `10.10.20.100:5000` لمدة 60 ثانية.
4. `demo_04_attack_from_host.mn` — SYN flood محدود من `h5` إلى `h2:5000`.
5. تجارب من الـprimary servers إلى خوادم الـbackup المقابلة:
   - `demo_05a_attack_from_dns_server_h1.mn` — 50 TCP SYN من DNS primary `h1` إلى DNS backup `h17:53`، بفاصل 100ms.
   - `demo_05b_attack_from_web_server_h2.mn` — 5 TCP SYN من Web/API primary `h2` إلى Web/API backup `h18:5000`، بفاصل 200ms. ده اختبار SYN وليس اتصال TCP مكتملًا.
   - `demo_05c_attack_from_https_server_h3.mn` — Nmap SYN scan للمنافذ `1–1024` على HTTPS backup `h19`، بمهلة قصوى 60 ثانية.
   - `demo_05d_attack_from_ssh_server_h4.mn` — 30 محاولة POST بكلمة مرور خاطئة من SSH primary `h4` إلى صفحة تسجيل الدخول على Web/API backup `h18:5000`، بمعدل محاولة تقريبًا كل ثانية.
6. `demo_06_attack_from_loadbalancer.mn` — 30 محاولة POST بكلمة مرور خاطئة من `h38` إلى صفحة تسجيل الدخول على `h2:5000`.
7. `demo_07_persistent_employee_flow.mn` — ping مستمر من `h21` إلى `h22`.
8. `demo_08_ssh_it_admin.mn` — SSH من `h36` و`h37` إلى VIP `h38:2222`.
9. `demo_09_attack_from_server_and_loadbalancer_simultaneous.mn` — هجوم متزامن من `h2` و`h38` إلى `h21:5000` لمدة 20 ثانية.
10. `demo_10_udp_burst_from_web_server_h2_to_web_api_backup_h18.mn` — 100 UDP packets من Web/API primary `h2` إلى backup `h18:5000`، بفاصل 200ms (حوالي 20 ثانية). يعمل في الخلفية؛ السجل `/tmp/demo10_udp_100.log` والـPID في `/tmp/demo10_udp_100.pid`.
11. `demo_11_long_udp_burst_from_web_server_h2_to_web_api_backup_h18.mn` — 5000 UDP packets من `h2` إلى `h18:5000`، بمعدل نحو 5 packets/ثانية (حوالي 16 دقيقة و40 ثانية). يعمل في الخلفية؛ السجل `/tmp/demo11_udp_5000.log` والـPID في `/tmp/demo11_udp_5000.pid`.

تحتاج سيناريوهات `hping3` إلى وجود `hping3` داخل الـhost المُرسل، كما يحتاج سيناريو Nmap إلى وجود `nmap` على `h3`.

## إيقاف الحركة الطويلة

تنتهي اتصالات Demo 03 تلقائيًا بعد 60 ثانية. لإيقاف Demo 07:

```text
h21 pkill -f 'ping -c 1 -W 1 10.10.50.22'
```

لإيقاف Demo 10 أو Demo 11 قبل اكتماله، من `mininet>`:

```text
h2 sh -c 'kill "$(cat /tmp/demo10_udp_100.pid)" 2>/dev/null || true'
h2 sh -c 'kill "$(cat /tmp/demo11_udp_5000.pid)" 2>/dev/null || true'
```

## متابعة Load Balancer وFlow stats

من طرفية عادية أثناء تشغيل Mininet:

```bash
curl -sS http://127.0.0.1:8080/network/load-balancer/stats | python3 -m json.tool
curl -sS http://127.0.0.1:8080/stats/flow/5 | python3 -m json.tool
```

في وضع التشغيل المحلي بلا مصادقة، endpoints المحلية لا تتطلب API token. أبقي واجهة Ryu على localhost ولا تكشفي المنفذ `8080` عبر نفق عام بلا طبقة حماية مستقلة.

## ملاحظة SSH

يتطلب Demo 08 أن تكون خدمات SSH الخلفية شغالة، وأن تكون إعدادات الدخول التجريبية متاحة محليًا، مع `sshpass` إذا كان الدخول التلقائي مطلوبًا.
