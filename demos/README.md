# SecureIoT — Separate Mininet Demos

كل ملف مستقل ويتشغل من داخل `mininet>` بالأمر:

```text
source /home/ubuntu/demo_cases/<demo-file>.mn
```

## الملفات

1. `demo_01_employee_to_server.mn` — `h21` إلى VIP `h38:5000` ثم backend `h2`.
2. `demo_02_employee_to_employee.mn` — `h21` إلى `h22`.
3. `demo_03_long_active_requests.mn` — ثمانية request loops طويلة من `h21` إلى VIP `10.10.20.100:5000`.
4. `demo_04_attack_from_host.mn` — `h5` إلى `h2:5000`.
5. Attack from Server — أربعة demos منفصلة:
   - `demo_05a_attack_from_dns_server_h1.mn` — `h1:53` إلى `h21`.
   - `demo_05b_attack_from_web_server_h2.mn` — `h2:5000` إلى `h21`.
   - `demo_05c_attack_from_https_server_h3.mn` — `h3:443` إلى `h21`.
   - `demo_05d_attack_from_ssh_server_h4.mn` — `h4:2222` إلى `h21`.
6. `demo_06_attack_from_loadbalancer.mn` — `h38` إلى `h2:5000`.
7. `demo_07_persistent_employee_flow.mn` — ping مستمر من `h21` إلى `h22`.
8. `demo_08_ssh_it_admin.mn` — SSH من `h36` و`h37` إلى VIP `h38:2222`.

## متابعة الـ flows

من terminal آخر:

```bash
export SECUREIOT_API_TOKEN='ضع التوكن محليًا فقط'
for dpid in 1 4; do
  echo "=== s$dpid ==="
  curl -sS --fail-with-body \
    -H "Authorization: Bearer $SECUREIOT_API_TOKEN" \
    "http://127.0.0.1:8080/stats/flow/$dpid" | jq .
done

curl -sS --fail-with-body \
  -H "Authorization: Bearer $SECUREIOT_API_TOKEN" \
  'http://127.0.0.1:8080/topology/paths?source=h21&destination=h22' | jq .
```

## إيقاف الـ demos الطويلة

```text
h21 pkill -f demo03
h21 pkill -f 'ping -c 1 -W 1 10.10.50.22'
```

ملاحظة: حالة SSH تحتاج أن تكون خدمات SSH الخلفية شغالة، وملفا `SECUREIOT_SSH_USERNAME` و`SECUREIOT_SSH_PASSWORD` متاحين في البيئة، مع وجود `sshpass` إذا كان الدخول التلقائي مطلوبًا.

9. `demo_09_attack_from_server_and_loadbalancer_simultaneous.mn` — هجوم متزامن من `h2` و`h38` إلى `h21:5000` لمدة 20 ثانية.

## هجوم السيرفر والـ Load Balancer معًا

```text
mininet> source /home/ubuntu/demo_cases/demo_09_attack_from_server_and_loadbalancer_simultaneous.mn
```

هذا الديمو يستخدم `hping3` داخل `h2` و`h38` لتبدأ الحزمتان في نفس الوقت. إذا لم يكن مثبتًا داخل الـ Mininet hosts، ثبّته على الـ VM أولًا. ملفات اللوج:

```text
/tmp/demo09_h2_to_h21.log
/tmp/demo09_h38_to_h21.log
```
