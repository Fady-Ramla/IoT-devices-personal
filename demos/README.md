# SecureIoT — Separate Mininet Demos

شغّلي topology أولًا. من موجه `mininet>`، شغّلي أي سيناريو مستقل بالأمر التالي، مع استبدال اسم الملف:

```text
source ./demos/<demo-file>.mn
```

## السيناريوهات

1. `demo_01_employee_to_server.mn` — `h21` إلى VIP `10.10.20.100:5000` ثم backend `h2`.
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
10. `demo_10_udp_burst_from_web_server_h2_to_web_api_backup_h18.mn` — يرسل طلب HTTP طبيعيًا واحدًا من `h19` إلى VIP `10.10.20.100:5000/health` قبل الاختبار، ثم يرسل طلبًا ثانيًا بعد 12 ثانية من بدء الديمو. يبدأ بعد 4 ثوانٍ اختبار محدود من `h2` إلى `h18:5000` (100 TCP SYN بفاصل 200ms؛ نحو 20 ثانية)، ما يترك قرابة 8 ثوانٍ لتفعيل BLOCK لـ`h2` من Security/control قبل الطلب الثاني ومقارنة النتيجة قبل/بعد rerouting. لا تحظري `h19`. سجل الطلبين `/tmp/demo10_normal_h19_vip.log` وPID في `/tmp/demo10_normal_h19_vip.pid`؛ سجل الاختبار `/tmp/demo10_tcp_100.log` وPID في `/tmp/demo10_tcp_100.pid`. MAC الخاص بـ`h2` يُحفظ في `/tmp/demo10_h2_mac.txt`.
11. `demo_11_long_udp_burst_from_web_server_h2_to_web_api_backup_h18.mn` — 5000 TCP SYN packets من `h2` إلى `h18:5000`، بمعدل نحو 5 packets/ثانية (حوالي 16 دقيقة و40 ثانية). يعمل في الخلفية؛ السجل `/tmp/demo11_tcp_5000.log` والـPID في `/tmp/demo11_tcp_5000.pid`.
12. `demo_12_block_reroute_normal_http.mn` — يبدأ HTTP طبيعيًا كل ثانيتين من `h19` إلى VIP `10.10.20.100:5000`، وبعدها بأربع ثوانٍ يبدأ هجومًا محدودًا من `h2` إلى `h18:5000` (100 SYN بمدة قصوى 20 ثانية). الـflow الطبيعي `h19 → VIP` لا يستخدم المهاجم أو الخادم المستهدف كطرف، ويمر في المسار المرصود عبر `s5–s1–s2`؛ أما هجوم `h2 → h18` فيستخدم وصلة `s1–s5`. شغّلي BLOCK من Security أثناء الهجوم، باستخدام نفس مسار القرار الذي يعمل عندك. يحفظ الديمو MAC الخاص بـ`h2` في `/tmp/demo12_h2_mac.txt`.

13. `demo_13_ping_h20_to_h10_attack_h21_to_h7.mn` — حركة عادية خفيفة من `h20` إلى `h10`: خمس رسائل ping مفردة، واحدة كل 30 ثانية، ثم اختبار SYN محدود من `h21` إلى `h7:80` بمعدل 10 حزم/ثانية لمدة 5 ثوانٍ. سجل ping في `/tmp/demo13_h20_to_h10.log` وPID في `/tmp/demo13_h20_to_h10.pid`؛ MAC الخاص بـ`h21` في `/tmp/demo13_h21_mac.txt`. لإيقاف ping قبل اكتمال الرسائل الخمس: `h20 sh -c 'kill "$(cat /tmp/demo13_h20_to_h10.pid)" 2>/dev/null || true'`.

14. `demo_14_block_reroute_normal_http_h21_to_vip.mn` — HTTP طبيعي من `h21` إلى VIP `10.10.20.100:5000` كل ثانيتين (حد أقصى 30 طلبًا)، مع SYN test محدود من `h2` إلى `h18:5000` (10 SYN/s، بحد أقصى 20 ثانية). احمي `h21` من Shadow auto-enforcement قبل تشغيل Ryu، ثم اعملي BLOCK يدويًا لـ`h2` فقط. المتوقع عزل الوصلة المشتركة `s1–s5` وفحص rerouting للـflow الطبيعي `h21 → VIP`. MAC file: `/tmp/demo14_h2_mac.txt`; HTTP log/PID: `/tmp/demo14_normal_h21_vip.log` و`/tmp/demo14_normal_h21_vip.pid`.

### Demo 12: تنفيذ BLOCK والتحقق من rerouting

من طرفية عادية على جهاز Ryu، بعد بدء الديمو وظهور الهجوم، اقرئي MAC المهاجم الذي حفظه الديمو على الجهاز نفسه:

```bash
H2_MAC=$(cat /tmp/demo12_h2_mac.txt)
curl -i -X POST http://127.0.0.1:8080/network/action \
  -H 'Content-Type: application/json' \
  -H "X-SecureIoT-Token: $SECUREIOT_CONTROL_TOKEN" \
  -d "{\"action\":\"BLOCK_DEVICE\",\"mac\":\"$H2_MAC\",\"host_ip\":\"10.10.20.2\",\"request_id\":\"DEMO12-BLOCK-H2-001\",\"reason\":\"controlled demo 12 attack block\",\"attack_flow\":{\"src_ip\":\"10.10.20.2\",\"dst_ip\":\"10.10.20.8\",\"ip_proto\":6,\"dst_port\":5000}}"
```

يفرض هذا الطلب الحظر على `h2` صراحةً؛ لا يرسل ملف الديمو قرار BLOCK تلقائيًا. راقبي HTTP الطبيعي وسجلات الأحداث والاستعادة:

```bash
curl -sS http://127.0.0.1:8080/firewall/events | python3 -m json.tool
curl -sS http://127.0.0.1:8080/network/events | python3 -m json.tool
curl -sS http://127.0.0.1:8080/controller/resilience | python3 -m json.tool
curl -sS 'http://127.0.0.1:8080/topology/paths?source=10.10.20.19&destination=10.10.20.100' | python3 -m json.tool
```

مع المصادقة المفعّلة، أضيفي `Authorization: Bearer $SECUREIOT_API_TOKEN` لطلبات GET أعلاه. النجاح المتوقع: حدث `BLOCK_DEVICE` للمهاجم، حدث فشل/عزل للرابط، وظهور مسار بديل للـHTTP الطبيعي أو `last_recovery.rerouted > 0` في Resilience. إذا كان للرابط أو المضيف حظر/عزل قديم، ابدئي تشغيلًا نظيفًا قبل الاختبار؛ وإلا قد لا يكون هناك مسار بديل متاح.

تحتاج سيناريوهات `hping3` إلى وجود `hping3` داخل الـhost المُرسل، كما يحتاج سيناريو Nmap إلى وجود `nmap` على `h3`.

### Demo 14: BLOCK الهجوم وإعادة توجيه HTTP الطبيعي

الناتج السابق أظهر أن Shadow حظر `h21` الطبيعي تلقائيًا (`10.10.50.21`) قبل اختبار rerouting. لمنع تكرار ذلك، أوقفي Ryu ثم أعيدي تشغيله مع حماية `h21` من Shadow enforcement. في أمر التشغيل المعتاد الذي يستخدم `sudo env`، أضيفي السطر التالي ضمن متغيرات البيئة قبل `ryu-manager`، مع الاحتفاظ بأي IPs محمية عندك وإضافتها مفصولة بفواصل:

```bash
SECUREIOT_PROTECTED_IPS=10.10.50.21 \
```

هذا الإعداد يمنع **Shadow verdict فقط** من حظر `h21`؛ لا يمنع أمر BLOCK اليدوي الموثق أدناه. بعد تشغيل Ryu والتأكد من خلو الحالة السابقة، شغّلي الديمو من `mininet>`، ثم من Terminal منفصل على جهاز Ryu أثناء نافذة SYN التي تدوم حتى 20 ثانية نفّذي BLOCK يدويًا لـ`h2` (وليس `h21`):

```shell
H2_MAC=$(cat /tmp/demo14_h2_mac.txt)
curl -i -X POST http://127.0.0.1:8080/network/action \
  -H 'Content-Type: application/json' \
  -H "X-SecureIoT-Token: $SECUREIOT_CONTROL_TOKEN" \
  -d "{\"action\":\"BLOCK_DEVICE\",\"mac\":\"$H2_MAC\",\"host_ip\":\"10.10.20.2\",\"request_id\":\"DEMO14-BLOCK-H2-$(date +%s)\",\"reason\":\"controlled demo 14 normal-flow reroute\",\"attack_flow\":{\"src_ip\":\"10.10.20.2\",\"dst_ip\":\"10.10.20.8\",\"ip_proto\":6,\"dst_port\":5000}}"
```

راقبي `/tmp/demo14_normal_h21_vip.log` من Mininet وافحصي `GET /controller/resilience`. تأكدي أن الحدث اليدوي يستهدف `10.10.20.2` وأن link failure هو `(1,5)`؛ النجاح المطلوب هو flow غير محظور من `10.10.50.21` إلى `10.10.20.100` مع `rerouted > 0` ومسار بديل لا يمر عبر `(1,5)`. لو ظهر BLOCK لـ`10.10.50.21`، أوقفي التجربة؛ حماية Shadow لم تصل إلى عملية Ryu. بعد الاختبار، أعيدي وصلة `s1–s5` إلى وضعها الطبيعي من Mininet بـ`link s1 s5 up` ثم اعملي UNBLOCK لـ`h2`.

## إيقاف الحركة الطويلة

تنتهي اتصالات Demo 03 تلقائيًا بعد 60 ثانية. لإيقاف Demo 07:

```text
h21 pkill -f 'ping -c 1 -W 1 10.10.50.22'
```

لإيقاف العمليات الخلفية في Demo 10 أو Demo 11 أو Demo 14 قبل اكتمالها، من `mininet>`:

```text
h19 sh -c 'kill "$(cat /tmp/demo10_normal_h19_vip.pid)" 2>/dev/null || true'
h2 sh -c 'kill "$(cat /tmp/demo10_tcp_100.pid)" 2>/dev/null || true'
h2 sh -c 'kill "$(cat /tmp/demo11_tcp_5000.pid)" 2>/dev/null || true'
h19 sh -c 'kill "$(cat /tmp/demo12_normal_h19_vip.pid)" 2>/dev/null || true'
h2 sh -c 'kill "$(cat /tmp/demo12_attack_h2_h18.pid)" 2>/dev/null || true'
h21 sh -c 'kill "$(cat /tmp/demo14_normal_h21_vip.pid)" 2>/dev/null || true'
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
