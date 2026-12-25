<p align="center">
  <img src="assets/logo.svg" width="96" height="96" alt="Ephem Logo" />
</p>

<h1 align="center">Ephem</h1>

<p align="center">
  <a href="README.md">English</a> ·
  <strong>العربية</strong> ·
  <a href="README.zh-CN.md">简体中文</a> ·
  <a href="README.zh-TW.md">繁體中文</a>
</p>

<p align="center">
  <strong>مراقب وكلاء الذكاء الاصطناعي لنظام Windows ومدقق الأمان ومفتاح الإيقاف الفوري.</strong><br />
  اعرف بالضبط ما يفعله وكلاء البرمجة بالذكاء الاصطناعي (Claude Code وCodex وAider وAntigravity والوكلاء المخصصون بـ Python/Node) على جهازك—شجرة العمليات، قراءة/كتابة/حذف الملفات، واتصالات الشبكة—وقم بتجميدهم أو إنهائهم أو عزلهم بنقرة واحدة.
</p>

<p align="center">
  <a href="https://github.com/ZainYoussef/Ephem/releases/latest"><img src="https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-0078D4?logo=windows" alt="Platform" /></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/built%20with-Rust-orange?logo=rust" alt="Rust" /></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue" alt="License" /></a>
</p>

<p align="center">
  <strong><a href="https://github.com/ZainYoussef/Ephem/releases/latest">⬇ تنزيل أحدث إصدار (<code>ephem.exe</code>)</a></strong> · لا يحتاج إلى تثبيت · شغّله كمسؤول (Administrator) · <code>v0.1.1</code>
</p>

<div dir="rtl">

> **النطاق:** Ephem أداة مراقبة واستجابة تعمل في مساحة المستخدم (user-space) باستخدام ETW وWFP الديناميكي—وليس برنامج مكافحة فيروسات أو EDR أو بروكسي لفك تشفير TLS. يراقب الأحداث بعد أن يصدرها Windows ويتيح لك إيقاف أي ضرر لاحق بسرعة.

<p align="center">
  <img src="assets/demo.gif" width="900" alt="Ephem Timeline Viewer Demo" /><br />
  <sub>عرض توضيحي محاكى: <code>self_test_agent.py</code> &larr; تنبيه <code>.env</code> &larr; تجميد <code>Ctrl+Alt+Shift+K</code> &larr; قطع واستعادة شبكة WFP الديناميكية</sub>
</p>

---

## لماذا Ephem؟

يقوم وكلاء البرمجة بالذكاء الاصطناعي بتشغيل الأوامر، وتثبيت الحزم، وتعديل ملفات الإعدادات، والاتصال بواجهات API خارجية تلقائيًا. يعمل Ephem بهدوء في شريط النظام باستهلاك ذاكرة **~22–32 MB RAM** ويمنحك:

- **تتبع كامل لشجرة العمليات:** يطابق الوكلاء المعرّفين (وجميع العمليات الفرعية التابعة لهم) عبر موفري ETW (`Kernel-Process` و`Kernel-File` و`Kernel-Network` و`DNS-Client`) حتى عند خروج العملية الأب مبكرًا.
- **خط زمني واضح وقواعد مباشرة:** راقب الوصول إلى الملفات والأوامر الفرعية والاتصالات الصادرة والتنبيهات في الوقت الفعلي. عدّل المطابقات والقواعد مباشرة داخل تبويب **القواعد وقطع الشبكة (Rules & Network Cuts)** مع إعادة تحميل فورية دون إعادة تشغيل.
- **احتواء بنقرة واحدة ومفتاح إيقاف فوري:** جمّد (**Freeze**) أو استأنف (**Resume**) أو أنهِ (**Kill**) شجرة عمليات الوكيل بالكامل (`Ctrl+Alt+Shift+K` من أي مكان)، أو اقطع الاتصال الخارجي عبر فلاتر **Windows Filtering Platform (WFP)** الديناميكية (تُزال تلقائيًا عند خروج Ephem أو تعطلّه).
- **دون استهلاك غير ضروري لذاكرة الرسوميات:** تعمل نافذة الخط الزمني (Timeline) كعملية منفصلة `--viewer` عند الطلب فقط—إغلاق النافذة يحرّر فورًا **~88–122 MB** من ذاكرة الواجهة والرسوميات بينما يستمر الخادم في الخلفية بالمراقبة.
- **سجلات تدقيق JSONL محلية:** صدّر السجل عند الطلب أو فعّل التسجيل المستمر مع تدوير الملفات وإخفاء الأسرار المعروفة في أسطر أوامر بدء العمليات.

## البنية المعمارية

</div>

<div dir="ltr">

```mermaid
flowchart LR
    ETW["Windows ETW<br/>(Process / File / Net / DNS)"] --> PF["Lock-free PidFilter"]
    PF --> TDH["TDH Decoder"]
    TDH --> R["Router & Rules Engine<br/>(ArcSwap hot reload)"]
    R --> S["Bounded Ring Store<br/>+ JSONL Exporter"]
    R --> CTRL["Process Control<br/>& Dynamic WFP"]
    S <-->|"Hardened Named Pipe<br/>(ACL + client PID check)"| UI["On-demand --viewer<br/>(egui, exits on close)"]
```

</div>

<div dir="rtl">

- **اتصال داخلي محمي (IPC):** قناة مسمّاة أحادية المثيل (`\\.\pipe\Ephem.IPC.v1`) مقيّدة بـ `SYSTEM` و`Administrators`، وتتحقق من أن معرّف العملية (PID) للعميل يطابق العارض الذي شغّله الخادم.
- **ضوابط أمان صارمة:** حماية عمليات نظام Windows الحرجة وملف `ephem.exe` نفسه سواء عند التتبع أو قبل التجميد/الإنهاء. يتتبع الاستئناف مفاتيح `ProcessKey` التي جمّدها Ephem بنفسه فقط.

---

## البدء السريع

1. **التنزيل:** حمّل `ephem.exe` (وملف `rules.toml` اختياريًا) من **[أحدث إصدار](https://github.com/ZainYoussef/Ephem/releases/latest)**. لا حاجة لمُثبّت.
2. **التشغيل:** افتح `ephem.exe` ووافق على نافذة UAC (صلاحيات المسؤول مطلوبة لـ ETW وWFP).
   - التشغيل الافتراضي يفتح نافذة **الخط الزمني (Timeline)** فورًا.
   - للتشغيل المخفي في شريط النظام استخدم `.\ephem.exe --tray` (أو `--minimized`).
3. **ترتيب البحث عن الإعدادات:** `--rules <PATH>` ← `rules.toml` بجانب `ephem.exe` ← `.\rules.toml` ← الإعدادات المدمجة.

### أيقونة شريط النظام

| الشارة | المعنى |
|---|---|
| 🟢 علامة صح خضراء | قيد المراقبة (خامل) |
| 🟡 نقطة كهرمانية | قيد المراقبة (جلسة وكيل نشطة أو أكثر) |
| 🔴 علامة `!` حمراء | توجد جلسة مجمدة (`انقر بزر الفأرة الأيمن للاستئناف`) أو قطع شبكة WFP نشط |
| ⚪ رمز إيقاف مؤقت رمادي | المراقبة متوقفة مؤقتًا |

- **النقر الأيسر** يفتح أو يركّز نافذة **Timeline**.
- **النقر الأيمن** يوفّر الوصول السريع إلى: **استئناف الكل (Resume All Frozen (N))** عند وجود جلسات مجمدة، **تجميد الكل (Freeze All)**، **إنهاء الكل (Kill All)**، **استعادة جميع الشبكات (Restore All Networks)**، **إيقاف مؤقت / استئناف (Pause / Resume)**، **خطاف الإدخال الاصطناعي (Synthetic Input Hook (Opt-In))**، **إعادة تحميل القواعد (Reload rules)**، **تصدير JSONL (Export JSONL)**، **الاختبار الذاتي الآمن (Run Safe Self-Test)**، و**خروج (Exit Ephem)**.
- عند الخروج مع وجود وكيل مجمد، ستظهر نافذة تأكيد: **Yes** (استئناف الكل ثم الخروج)، **No** (الخروج وتركها مجمدة—لن يتذكر Ephem بعد إعادة التشغيل أي PIDs جمدها)، أو **Cancel**.

---

## المطابقات المدمجة والقواعد الافتراضية

المطابقات الابتدائية في [rules.toml](rules.toml):

| المطابق | الملفات التنفيذية | `cmdline_contains` |
|---|---|---|
| **Claude Code** | `claude.exe`, `node.exe` | `claude`, `@anthropic-ai/claude-code` |
| **OpenAI Skydive / Codex** | `codex.exe`, `chatgpt.exe`, `node.exe` | `codex`, `skydive` |
| **Python Coding Agent** | `python.exe`, `python3.exe` | `aider`, `langchain`, `autogpt`, `crewai`, `self_test_agent.py` |
| **Antigravity** | `agy.exe`, `Antigravity IDE.exe` | *(يستثني crashpad وutility وgpu-process وrenderer)* |

تغطي القواعد الافتراضية قراءة/كتابة/حذف الملفات الحساسة (`.env` و`.ssh` و`*.pem` وملفات الاعتماد JSON و`.aws/credentials` و`.npmrc` و`.pypirc` ومجلد Startup و`.git/config`)، وأدوات التنزيل المشبوهة (`curl` و`certutil` و`bitsadmin` وPowerShell و`mshta`)، وأوامر الثبات (`schtasks` و`reg` و`sc`)، والمنافذ الخارجية غير المعتادة (`4444` و`5555` و`6667` و`9001`)، وقواعد إيقاف التشغيل المنفصلة (`system-shutdown-cli` و`powershell-shutdown-command`).

جميع القواعد الافتراضية تستخدم إجراءات غير مدمرة (`alert` أو `log`). الإجراءات التلقائية مثل `suspend_tree` و`kill_tree` و`cut_network_and_alert` اختيارية بالكامل.

> **ملاحظة تعديل القواعد:** عند النقر على **حفظ وتطبيق (Save & Apply)** يتحقق Ephem من الإعدادات، وينشئ نسخة احتياطية `.bak` لمرة واحدة قبل أول كتابة فوقية، ويكتب الملف بشكل ذري ثم يعيد التحميل فورًا. تُزال تعليقات `#` داخل TOML عند إعادة الكتابة (لكنها تبقى محفوظة في ملف `.bak`).

---

## الإعدادات وتصدير سجلات التدقيق

أهم إعدادات `[general]` في [rules.toml](rules.toml):

| الإعداد | الافتراضي | الغرض |
|---|---|---|
| `max_events` / `max_memory_mb` | `50000` / `64` | الحد الأقصى لمخزن الأحداث في الذاكرة |
| `panic_hotkey` / `panic_action` | `"Ctrl+Alt+Shift+K"` / `"freeze_all"` | الاختصار العام (`freeze_all` أو `kill_all`؛ يُحدّث فورًا عند الحفظ) |
| `export_dir` / `auto_export_jsonl` | `"./logs"` / `false` | يكتب `ephem-audit.jsonl` داخل `export_dir` (`./logs/ephem-audit.jsonl`) |
| `export_max_mb` / `export_keep_files` | `50` / `5` | تدوير ملفات السجل حسب الحجم |
| `redact_sensitive_values` | `true` | إخفاء الأسرار المعروفة في أسطر أوامر بدء العمليات |
| `enable_mouse_hook` | `false` | تفعيل خطاف `WH_MOUSE_LL` الاختياري لرصد نقرات الماوس الاصطناعية |
| `track_file_info_ops` | `false` | تضمين أحداث `file_query_info` و`file_set_info` عالية الحجم |
| `parent_exit_grace_ms` | `5000` | مهلة ربط العمليات الفرعية بالعملية الأب بعد خروجها |

يقوم التصدير المستمر بالتفريغ والمزامنة فورًا عند تنبيهات `Critical`. إخفاء الأسرار يعتمد على الأنماط (Bearer و`--api-key`/`--token`/`--secret`/`--password` و`KEY`/`TOKEN`/`SECRET`/`PASSWORD=...`) ويقتصر على أسطر أوامر بدء العمليات—راجع السجلات قبل مشاركتها.

---

## الاختبار الذاتي الآمن وسطر الأوامر

يحتوي Ephem على **اختبار ذاتي مدمج بـ Rust** (اتصال محلي `127.0.0.1` فقط + مجلد مؤقت `%TEMP%`). شغّله من **Run Safe Self-Test** في الواجهة/شريط النظام أو مباشرة من الطرفية *(إصدارات Release تطلب UAC)*:

```powershell
.\ephem.exe --self-test
```

> **ملاحظة:** يتحقق المطابق الافتراضي `Ephem Self-Test` من `exe = ["ephem.exe"]` و`cmdline_contains = ["--self-test"]`. إذا أعدت تسمية الملف التنفيذي فحدّث المطابق في `rules.toml`. وبما أن Ephem يرفض تجميد أو إنهاء أو حجب شبكته الخاصة، يتحقق الاختبار الذاتي المدمج من **القياس والتنبيهات**.

| الخيار | الغرض |
|---|---|
| `--tray` / `--minimized` | بدء التشغيل مخفيًا في شريط النظام |
| `--open` | فتح نافذة Timeline عند التشغيل (الافتراضي) |
| `--rules <PATH>` | استخدام ملف `rules.toml` مخصص |
| `--export <PATH>` | تسجيل JSONL مستمر إلى المسار المحدد |
| `--cli` / `--hide-unresolved` | متتبع طرفية دون واجهة (يُبنى مع `--features console`) |
| `--enable-mouse-hook` | تفعيل رصد الإدخال الاصطناعي لهذه الجلسة |
| `--validate-rules`, `--dump-schema`, `--replay <PATH>`, `--help`, `--version` | أدوات مساعدة *(تعمل بدون صلاحيات مسؤول عند البناء مع `--features no-manifest`)* |

---

## الأداء الملاحظ

أرقام مرجعية مقاسة على إصدار Release لنظام Windows 10/11 أثناء مراقبة جلسات Antigravity نشطة (وليست ضمانًا ثابتًا):

| المقياس | القيمة الملاحظة |
|---|---|
| حجم الملف التنفيذي | ~9.2 MB |
| ذاكرة الخادم المخفي في شريط النظام | ~22–32 MB |
| ذاكرة عارض Timeline عند فتحه | ~88–122 MB *(تختلف حسب تعريف GPU)* |
| `EventsLost` / `RealTimeBuffersLost` في ETW | `0` / `0` |
| أحداث مفقودة بالقناة / أخطاء فك ترميز | `0` / `0` |

---

## الأمان والقيود

- **مراقبة تفاعلية في مساحة المستخدم:** يطلق Windows أحداث ETW بعد بدء العملية؛ يرصد Ephem ويستجيب ولا يمنع القراءة قبل حدوثها.
- **لا فحص للمحتوى أو فك تشفير TLS:** يسجّل مسارات الملفات وبيانات الشبكة فقط—لا يقرأ محتوى الملفات أو حمولات HTTPS.
- **قطع شبكة WFP على مستوى الملف التنفيذي:** حجب `node.exe` أو `python.exe` يحجب الاتصال الصادر لكل العمليات التي تستخدم ذلك الملف. أداة إعادة ضبط المقابس النشطة تستهدف اتصالات **IPv4 TCP** فقط.
- **ربط DNS وتغطية العمليات:** ربط DNS مؤقت واعتمادي على الذاكرة المخبأة؛ قد تترك العمليات المحمية أو الخاطفة فجوات.
- **الإيقاف المؤقت مقابل الخروج:** الإيقاف المؤقت يوقف نشر الأحداث وتقييم القواعد مع إبقاء التتبع والذاكرة المخبأة نشطين. استخدم **Exit Ephem** لإيقاف جلسة ETW.
- **ملف تنفيذي غير موقّع:** قد تظهر تحذيرات SmartScreen في Windows لإصدارات Release الحالية غير الموقّعة.

---

## البناء من المصدر

يتطلب Windows 10/11 وRust stable (`x86_64-pc-windows-msvc`) وVisual Studio Build Tools (C++ وWindows SDK).

```powershell
# تشغيل اختبارات مساحة العمل (بدون صلاحيات مسؤول)
cargo test --workspace --features agent-ui/no-manifest

# بناء إصدار Release -> target\release\ephem.exe
cargo build --release

# التحقق من القواعد الابتدائية
cargo run -p agent-ui --features no-manifest -- --validate-rules --rules rules.toml

# تشغيل متتبع الطرفية
cargo run -p agent-ui --features "console,no-manifest" -- --cli --rules rules.toml
```

### أدوات التطوير والاختبار

يبقى `scripts/self_test_agent.py` (وملف `.ps1`) في المستودع لأغراض التطوير فقط، لاختبار **Freeze / Resume / Kill Tree** و`--spawn-storm` و**قطع/استعادة شبكة WFP** على عملية `python.exe` منفصلة.

## سياسة توقيع الشفرة (Code Signing Policy)

**الحالة:** بانتظار موافقة [SignPath Foundation](https://signpath.org/)؛ الإصدارات الحالية (`v0.1.1`) غير موقّعة. بعد الموافقة، سيُقدَّم التوقيع المجاني عبر [SignPath.io](https://signpath.io/) بشهادة من [SignPath Foundation](https://signpath.org/).

- **البناء والإصدار:** تُبنى الملفات التنفيذية تلقائيًا على GitHub Actions (`windows-latest`) من الوسوم المعلَّمة في `ZainYoussef/Ephem`.
- **الموافقة:** يراجع المشرف الوحيد ([ZainYoussef](https://github.com/ZainYoussef)، مع تفعيل المصادقة الثنائية MFA) التغييرات ويوافق يدويًا على طلبات التوقيع.
- **الخصوصية:** يعمل Ephem محليًا بالكامل ولا يجمع أو يرسل أي بيانات مستخدم أو قياسات.

## الترخيص

مرخّص بشكل مزدوج بموجب **MIT OR Apache-2.0**. راجع [LICENSE-MIT](LICENSE-MIT) و[LICENSE-APACHE](LICENSE-APACHE).

</div>

