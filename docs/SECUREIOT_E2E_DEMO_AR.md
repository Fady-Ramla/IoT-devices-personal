# تشغيل Demo الشبكة end-to-end على VM

هذا المشغّل مخصص لبيئة Mininet التجريبية في هذا المستودع فقط. من جذر المستودع على VM، شغّل:

```bash
python3 mininet/run_e2e_demo.py
```

سيطلب `sudo` مرة واحدة إذا لزم، ثم يشغّل Ryu وRuntime API، وAI JSON mock محليًا على `127.0.0.1:5001`، وبعد جاهزية Ryu يبدأ Topology الـ38-host ويجري الاختبارات تلقائيًا. عند النهاية يوقف فقط عمليتي Ryu والـmock اللتين بدأهما هذا المشغّل، ويترك بقية الخدمات التي لم يبدأها كما هي.

## إعداد مطلوب مرة واحدة

لا يطبع المشغّل الأسرار. يجب أن يكون `SECUREIOT_API_TOKEN` (طوله 32 على الأقل) في `~/.secureiot_api_token` بصيغة `SECUREIOT_API_TOKEN=...`، و`SECUREIOT_CONTROL_TOKEN` (طوله 32 على الأقل) في `.env` بجذر المستودع. يلزم أن يتيح إعداد `.env` تشغيل runtime API؛ المشغّل يفعّل `SECUREIOT_ENABLE_RUNTIME_API=1` لعملية Ryu. تأكد كذلك أن Python المستخدم لتشغيل Topology يملك Mininet وOVS، وأن `run_ryu.sh` يجد `ryu-manager` (يكتشف تلقائيًا `ryu_env/bin/ryu-manager` إن وجد).

يمكن وضع `SECUREIOT_SSH_PASSWORD` في `.env` (ملف محلي غير مرفوع إلى GitHub) إذا أردت تمرير كلمة مرور حساب SSH التجريبي بدل قيمة topology الافتراضية. المشغّل لا يطبعها؛ تمرر إلى عملية SSH في البيئة ولا تُضاف إلى argv.

اختياريًا، لعمل GET عام على read-only gateway/ngrok من نفس التشغيل:

```bash
SECUREIOT_NGROK_GET_URL='https://YOUR-NGROK-HOST' python3 mininet/run_e2e_demo.py
```

العنوان يجب أن ينتهي إلى الـread-only gateway على `127.0.0.1:8090`، وليس إلى Ryu `:8080` أو Flask داخل Mininet. هذا الاختبار يرسل GET فقط ولا يرسل أي توكن إلى ngrok. إذا لم تحدد المتغير، يعرض المشغّل أن اختبار ngrok تم تخطيه.

## ما الذي يُختبر

- كل GET runtime المعرّفة في `runtime_network_api.py`: health/controller/topology، hosts/switches/links، flow/port/description stats على السويتشات الستة، VLAN، load balancer، IoT، firewall، paths، events، CLFF وresilience. يطبع كل استجابة JSON فعلية مع HTTP status.
- Ping محدود بين `h5` و`h16`، وبين الموظفين `h27` و`h28`، ثم قراءة hosts/flows/paths لإظهار أثر الترافيك.
- أربع طلبات HTTP على VIP `10.10.20.100:5000`، والتأكد من ظهور backend الأساسي `primary-web-api` والاحتياطي `backup-web-api`. بعدها يُحظر backend الأساسي `h2` مؤقتًا للتحقق من رد backup، ثم يُفك الحظر. ويُحظر `h38` مؤقتًا لاختبار Ryu VIP takeover، مع قراءة topology/events وتجربة VIP، ثم يُفك الحظر.
- فحص SSH policy على TCP: `h21` يجب أن يُمنع من `10.10.20.100:2222`، و`h36` و`h37` يجب أن يصلا إلى TCP listener. وفحص أن ping من فريق IT إلى SSH VIP ممنوع. إذا كانت أداة `sshpass` موجودة، يختبر المشغّل تسجيل دخول SSH الفعلي من `h36` و`h37` كذلك؛ وإلا يطبع SSH login كـSKIP ويبقى فحص TCP قائمًا.
- عزل وصلة واحدة محددة (`s2-s3`) لمدة قصيرة للتحقق من link events وCLFF/resilience ومحاولة المرور أثناء العزل، ثم restore؛ ويوجد recovery timeout احتياطي.
- POST JSON صالح إلى AI mock المحلي؛ يعرض كامل `features` و`context` وJSON الرد. وفي وضع E2E فقط يوجّه Ryu أيضًا عنوان AI flow poster إلى الـmock المحلي بدل أي عنوان AI production مضبوط في `.env`.

تقرير كل فحص مكتوب إلى `/tmp/secureiot-e2e-report.json`، وسجل Ryu والـmock إلى `/tmp/secureiot-e2e-ryu.log` و`/tmp/secureiot-e2e-ai-mock.log`. الكود لا يستخدم `New_Datasets` أو dataset collector. الـIoT simulators التي يبدأها إعداد الخدمات قد تضيف قراءات إلى live telemetry SQLite كما في التشغيل العادي، لكنها لا تكتب إلى بيانات التدريب.

## حدود السلامة والتشغيل

المشغّل يرفض البدء إذا كانت المنافذ المحلية `6633` أو `8080` أو `5001` مشغولة؛ لا يقتل ولا يعيد استخدام عمليات مجهولة. أوقف الخدمات القديمة يدويًا ثم أعد الأمر. كما أنه لا يشغّل `mn -c` تلقائيًا ولا يلمس ngrok أو إعدادات النظام. يجب أن تكون البيئة نظيفة وبلا topology Mininet أخرى نشطة.

حظر الأجهزة وقطع الوصلة مؤقتان ومحصوران في topology التي بدأها الاختبار. هناك `finally` لفك الحظر واستعادة الوصلة، والوصلة لها استعادة مؤجلة احتياطية. إذا انقطع الـVM أو قُتل النظام قبل تنفيذ `finally`، أعد تشغيل المشروع وتأكد من `/firewall/rules` و`/topology/links` قبل أي عرض؛ لا يُعدّ نجاح الاختبار مؤكدًا حتى يظهر في التقرير أن التنظيف تم.

الـAI mock يثبت عقد JSON وإرسال POST إلى endpoint محلي، لكنه لا يشغّل نموذج التنبؤ production. كذلك وصول `h36/h37` يثبت TCP policy، وليس نجاح مصادقة SSH. نتائج Ryu/Mininet/ngrok الحية لا يمكن اعتمادها إلا بعد تشغيل الأمر على VM؛ الفحوص المحلية للـsandbox تقتصر على syntax والاختبارات الوحدوية.
