# Lightpanda CDP & Security Compatibility Spike

وحدة Go مستقلة (`spike/lightpanda/go.mod`) تعتمد **على المكتبة القياسية فقط (stdlib-only)** لاختبار توافق محرك **Lightpanda** مع أوامر CDP وضمانات الأمان التي يعتمد عليها `nabd-browse` قبل تعديل حزم `internal/`.

## البنية

- [go.mod](go.mod): وحدة مستقلة بلا أي اعتماديات خارجية.
- [ws.go](ws.go): عميل WebSocket مصغر (RFC 6455) عبر TCP أو Unix domain socket مع استكشاف `/json/version`.
- [cdp.go](cdp.go): طبقة CDP JSON-RPC فوق WebSocket تدعم `sessionId` المسطّح و`Subscribe`.
- [servers.go](servers.go): خادم HTTP محلي لصفحة الاختبار، وبروكسي HTTP/CONNECT يفرض `407 Basic Auth`، ومستمع كناري لكشف التسرب المباشر.
- [tests.go](tests.go): اختبارات التوافق بالترتيب + فحص `F-01` و`F-07` والنصوص العربية + فحص البروكسي ومنع التسرب.
- [pages/test.html](pages/test.html): صفحة عربية RTL تحتوي نموذجًا مع `action` و`formaction` و`input[type=password]` و`autocomplete` و`select` وزرًّا محجوبًا.

## ما يختبره الـ Spike

1. اتصال WebSocket (TCP أو Unix socket) وفحص `/json/version`.
2. `Browser.getVersion`.
3. `Target.getTargets` و`Target.createTarget` و`Target.attachToTarget(flatten: true)` و`Page.enable`.
4. `Page.navigate` إلى خادم `http://127.0.0.1:0/test.html` + `Page.loadEventFired` + `Page.getNavigationHistory`.
5. `Accessibility.enable` و`Accessibility.getFullAXTree` على محتوى عربي/RTL وفحص وجود `backendDOMNodeId` وسلامة UTF-8.
6. سلسلة السمات لـ **F-01** و**F-07** عبر `DOM.describeNode` و`DOM.getAttributes` (`<input type="password" autocomplete="current-password">` و`<form action="https://other.example/pay">` و`<button formaction="https://other.example/override">`).
7. سلسلة التفاعل الكاملة: `DOM.scrollIntoViewIfNeeded` و`DOM.getContentQuads` و`DOM.resolveNode` و`Runtime.callFunctionOn` و`Runtime.releaseObject` و`DOM.focus`.
8. الإدخال: `Input.insertText` (عربي + إنجليزي) و`Input.dispatchMouseEvent` (نقر + عجلة) و`Input.dispatchKeyEvent` وتحديد `<select>`.
9. `Runtime.evaluate` مع `MutationObserver` و`awaitPromise: true` (نمط `WaitDOMQuiet`).
10. `Network.enable` (`Network.webSocketCreated`) و`Fetch.enable(handleAuthRequests: true)` مع `Fetch.requestPaused` (`continueRequest` و`failRequest`).
11. `Page.captureScreenshot` (التحقق من ترويسة PNG).
12. `Target.closeTarget` و`Browser.close` مع قراءة `VmRSS` / `VmHWM` على Linux.
13. في وضع `--spawn`:
    - تجربة تمرير `--proxy-server` ثم `--http-proxy`.
    - التحقق من استجابة `407 Proxy Authentication Required` وهل ينطلق `Fetch.authRequired` + `Fetch.continueWithAuth`.
    - التحقق من عدم اتصال Lightpanda مباشرة بالكناري (`127.0.0.1` أو `canary.test`) عند حجب البروكسي أو إغلاقه.

## طريقة التشغيل (على Linux / macOS / WSL2)

### 1. وضع الإطلاق التلقائي (موصى به — يشغّل كل الاختبارات بما فيها البروكسي والكناري)

```bash
cd spike/lightpanda
go run . --spawn --bin /usr/local/bin/lightpanda --transport unix --out report.json
```

أو عبر TCP:

```bash
go run . --spawn --bin /usr/local/bin/lightpanda --transport tcp --out report.json
```

### 2. وضع الاتصال بخادم يعمل مسبقًا

```bash
lightpanda serve --unix-socket /tmp/lp.sock
# في طرفية أخرى:
cd spike/lightpanda
go run . --target unix:///tmp/lp.sock --out report.json
```

أو عبر TCP:

```bash
lightpanda serve --host 127.0.0.1 --port 9222
# في طرفية أخرى:
cd spike/lightpanda
go run . --target ws://127.0.0.1:9222 --out report.json
```
