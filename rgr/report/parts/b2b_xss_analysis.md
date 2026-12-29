# Аналіз двох знахідок поза основним переліком: B2B-замовлення та XSS у videoHandler.ts

Об'єкт: OWASP Juice Shop v20.5.0, коміт `ab1f993` (`/Users/saszco/Desktop/kpi4_1course/bpz/rgr/work/juice-shop`). Аналіз виконано лише читанням коду. Жодного експлуатаційного запиту з кодом чи витяганням даних не виконувалось. Шляхи до файлів відносно кореня застосунку.

Профіль аудиту: «ін'єкції» (OWASP A03:2021).

---

## B2B (routes/b2bOrder.ts)

### Опис

- Точка входу: `POST /b2b/v2/orders`, реєстрація в `server.ts:686` (`app.post('/b2b/v2/orders', b2bOrder())`).
- Автентифікація: `server.ts:454` `app.use('/b2b/v2', security.isAuthorized())` вимагає JWT, підписаний сервером (RS256). Потрібен будь-який зареєстрований користувач, роль не перевіряється.
- Клієнтський вхід: `body.orderLinesData` (`routes/b2bOrder.ts:19`). Це довільний рядок із тіла запиту.
- Вразливий код: `routes/b2bOrder.ts:21-23`. Рядок `orderLinesData` передається в контекст `vm` разом з `safeEval` (notevil). Далі виконується `vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 })`. Тобто рядок від клієнта трактується як JavaScript-код і обчислюється через evaluator.
- Залежність: `package.json:128` `"notevil": "^1.3.3"`. У `package-lock.json:9090` зафіксовано версію 1.3.3, яка тягне `esprima ~1.0`.
- Обмеження: `timeout: 2000` (мс) у `runInContext`. Таймаут перехоплюється в `b2bOrder.ts:26` і повертає 503 та відмічає `rceOccupyChallenge`. Контроль ресурсів обмежений.

### Доказ (трасування даних)

1. Клієнт надсилає JSON з полем `orderLinesData` на `/b2b/v2/orders` з валідним JWT.
2. `isAuthorized` (`lib/insecurity.ts:52`) перевіряє лише підпис токена.
3. Значення `body.orderLinesData` без змін стає аргументом `safeEval(...)` у новому контексті `vm`.
4. `notevil` обчислює рядок як вираз JavaScript. `vm` тут працює лише як обгортка з таймаутом. За документацією Node.js модуль `node:vm` не є механізмом безпеки і не призначений для виконання недовірленого коду. Об'єкти з головного realm (`safeEval`) передаються в контекст напряму, тому межа ізоляції відсутня.
5. Статус notevil: пакет старий (версія 1.3.3, `esprima ~1.0`), підтримки в репозиторії немає, і він є обчислювачем коду, а не безпечною пісочницею. Конкретні опубліковані обходи (CVE/GHSA) у межах коду репозиторію не перевірялись, тому на них не посилаюся.

### Умова досяжності

- `routes/b2bOrder.ts:18`: код обчислення виконується лише якщо `utils.isChallengeEnabled(challenges.rceChallenge)` або `utils.isChallengeEnabled(challenges.rceOccupyChallenge)` повертає true. Інакше (`b2bOrder.ts:35-36`) повертається просте JSON-замовлення, і обчислення не відбувається.
- `data/static/challenges.yml:175-178` (`rceChallenge`) і `:1125-1128` (`rceOccupyChallenge`) мають `disabledEnv: [Docker, Heroku]`.
- `lib/utils.ts:191-220` (`getChallengeEnablementStatus`): якщо `safetyMode === 'enabled'`, або якщо `isDocker()` є істиною, челендж вимкнено. Значення `safetyMode` за замовчуванням: `config/default.yml:89` `safetyMode: auto`. У режимі `auto` вимкнення визначається середовищем. В Docker `isDocker()` (`lib/is-docker.ts`) дає true, а образ запускається з `USER 65532` (Dockerfile).
- Висновок: у стандартному Docker-контейнері функція вимкнена. Ендпоінт працює, але лише повертає замовлення без обчислення `orderLinesData`. Вразливий код досяжний за `safetyMode: disabled` або поза Docker (наприклад, локальний `npm start`, де `isDocker()` є false).

### Оцінка (CVSS 3.1)

Обраний вектор (виходимо з того, що код досяжний, а вихід із notevil-пісочниці в процес сервера є можливим, але потребує складного обходу):

**CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:H, оцінка 8.5**

Обґрунтування:
- AV:N: HTTP-ендпоінт.
- AC:H: для виходу за межі notevil потрібен спеціально сконструйований обхід evaluator, це не тривіально.
- PR:L: потрібен валідний JWT будь-якого користувача.
- UI:N: взаємодія користувача не потрібна.
- S:C: обчислення в процесі Node.js (сервер) виходить за межі компонента, який мав би обмежувати виконання.
- C:H / I:H / A:H: повний доступ до сервера в разі успішного обходу.

Розрахунок: ISS = 1 − (1−0.56)³ = 0.915; Impact (S:C) = 7.52·(0.915−0.029) − 3.25·(0.915−0.02)¹⁵ ≈ 6.05; Exploitability = 8.22·0.85·0.44·0.68·0.85 ≈ 1.78; Base = Roundup(1.08·(6.05+1.78)) = 8.5.

Для порівняння: якщо обхід відомий і доступний (AC:L), оцінка 9.2; якщо доступний лише DoS-ефект без виходу за межі (S:U, A:H, C:N, I:N), оцінка 6.5.

### CWE / OWASP

- CWE-94 (Improper Control of Generation of Code, code injection) і CWE-95 (Eval Injection), бо клієнтський рядок обчислюється як код.
- OWASP A03:2021 Injection.

### Рекомендація

Прибрати обчислення клієнтських даних (`safeEval`, `vm`) повністю: розбирати `orderLinesData` як JSON за фіксованою схемою з allowlist полів і типів (наприклад, через zod/ajv) і не викликати evaluator для вхідних даних.

### Класифікація

**ІП**: код-ін'єкція (eval клієнтського рядка) належить до A03:2021 (CWE-94/95), тобто до профілю «ін'єкції». Досяжність у Docker за замовчуванням відсутня (челендж вимкнено через `disabledEnv` і `safetyMode: auto`), що слід зазначити в тексті.

---

## videoHandler.ts:71 (XSS)

### Опис

- Місце: `routes/videoHandler.ts:71`. Рядок `compiledTemplate = compiledTemplate.replace('<script id="subtitle"></script>', '<script id="subtitle" type="text/vtt" data-label="English" data-lang="en">' + subs + '</script>')`.
- Значення `subs` (`videoHandler.ts:55`) отримується з `getSubsFromFile()` (`videoHandler.ts:80-84`). Це вміст файлу `frontend/dist/frontend/assets/public/videos/<config application.promotion.subtitles>` (за замовчуванням `owasp_promo.vtt`, `config/default.yml:60`). Вміст читається через `fs.readFileSync` (рядок 82) без екранування і вставляється в HTML сирим текстом.
- Маршрут: `server.ts:700` `app.get('/promotion', promotionVideo())`, без автентифікації.

### Доказ (трасування даних)

1. Запит `GET /promotion` викликає `promotionVideo()`. Функція читає шаблон `views/promotionVideo.pug`.
2. `getSubsFromFile()` читає файл субтитрів з диска при кожному запиті. Імʼя файлу береться з конфігурації, а не з запиту.
3. Вміст файлу без будь-якої обробки вставляється в `<script id="subtitle" type="text/vtt">…</script>` (рядок 71).
4. Якщо вміст містить `</script><script>…</script>`, браузер закриває елемент `script` і виконує наступний скрипт. Тобто рядок у файлі стає виконуваним HTML/JS.
5. Вхідне джерело: не параметр запиту, а збережене значення на диску. Записати файл можна через іншу вразливість: `/file-upload` (`server.ts:339`, без автентифікації) приймає ZIP, а `routes/fileUpload.ts:31-34` розпаковує записи за шляхом `uploads/complaints/<entry.path>`. Перевірка `absolutePath.includes(path.resolve('.'))` (рядок 33) дозволяє записи в межах кореня застосунку, отже запис у `frontend/dist/...` можливий через path traversal (CWE-22). Контейнер працює від `USER 65532`, а каталог застосунку належить цьому користувачу (`COPY --chown=65532:0`), тож запис можливий.

### Умова досяжності

- Docker за замовчуванням: маршрут `/promotion` і `/file-upload` не вимкнені через `disabledEnv` (перевірено в коді). Ланцюжок (ZIP path traversal, потім `GET /promotion`) досяжний без автентифікації.
- Обов'язкова умова ланцюжка: запис через zip-slip має бути успішним (розпакування в межах кореня застосунку). У коді для цього обмежень немає.
- Живу перевірку не виконувалось: за умовою завдання ланцюжок оцінено лише читанням коду.

### Оцінка (CVSS 3.1)

Вектор для збереженого XSS, що спрацьовує в браузері відвідувача сторінки `/promotion`:

**CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N, оцінка 6.1**

Обґрунтування:
- PR:N: `/file-upload` не вимагає автентифікації.
- UI:R: відвідувач має відкрити `/promotion`.
- S:C: виконання відбувається в браузері іншого користувача (інший компонент).
- C:L / I:L: зміна вмісту сторінки та доступ до даних у межах сесії сторінки. Якщо токен JWT читається зі сховища браузера, C зросте до H, і оцінка стане 8.2 (вектор C:H/I:L). Для консервативної оцінки взято C:L/I:L.

Розрахунок: ISS = 1 − (1−0.22)(1−0.22) = 0.392; Impact (S:C) = 7.52·(0.392−0.029) ≈ 2.73; Exploitability = 8.22·0.85·0.77·0.85·0.62 ≈ 2.84; Base = Roundup(1.08·(2.73+2.84)) = 6.1.

### CWE / OWASP

- CWE-79 (Improper Neutralization of Input During Web Page Generation, XSS).
- Ланцюжок пов'язаний з CWE-22 (path traversal у розпакуванні ZIP).
- OWASP A03:2021 Injection (CWE-79 входить до категорії).

### Рекомендація

Екранувати вміст субтитрів перед вставкою в HTML (або не вставляти його в HTML взагалі: передавати як окремий ресурс або JSON-дані з `Content-Type: text/vtt`), а також виправити zip-slip у `routes/fileUpload.ts` (перевіряти, що `path.resolve('uploads/complaints', entry.path)` лежить у `uploads/complaints`, а не в корені застосунку).

### Класифікація

**ІП**: XSS (HTML/JS-ін'єкція) є CWE-79, що належить до A03:2021 Injection, тобто до профілю «ін'єкції». Відповідь викладача щодо віднесення до «поза профілем» не відповідає класифікації OWASP, тому позначено ІП.
