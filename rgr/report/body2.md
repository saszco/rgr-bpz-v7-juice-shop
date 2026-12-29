# Розділ 2. Автоматизований аналіз

## 2.1. Конфігурація інструментів

Аналіз виконано за підходом лабораторної роботи 6, але в контейнерах Docker (інструменти на хості не встановлювались). Команди наведено в додатку А.

Таблиця 2.1 – Конфігурація інструментів автоматизованого аналізу

| Клас | Інструмент | Конфігурація | Область |
|---|---|---|---|
| SAST | Semgrep 1.189.0 | власні правила `injection.yml` + `p/typescript`, `p/nodejs`, `p/security-audit`; метрики вимкнено | `routes/`, `lib/`, `models/`, `server.ts` (114 файлів, 92 правила) |
| Секрети | gitleaks 8.30.1 | стандартні правила, з історією git (`gitleaks-history.json`) | весь каталог коду |
| SCA | `npm audit` | `--package-lock-only --omit=dev` | `package-lock.json`, промислові залежності |

Власний набір правил `semgrep-rules/injection.yml` (додаток А) містить три правила: SQL-запит із шаблонним рядком у `sequelize.query` (CWE-89), `$where` зі зчепленням рядків (CWE-943) та `eval` над динамічними даними (CWE-95). Вони доповнюють готові набори, які не розпізнають MarsDB-специфічний `$where`.

## 2.2. Зведення знахідок

Таблиця 2.2 – Зведення знахідок до виправлень

| Інструмент | Усього | Із них високої/критичної серйозності |
|---|---|---|
| Semgrep | 23 (10 ERROR, 13 WARNING) | 10 |
| gitleaks | 75 | не класифікується інструментом; після тріажу істинних 7 (9,3 %) |
| npm audit | 52 (2 low, 16 moderate, 25 high, 9 critical) | 34; усі 52 розглянуто в тріажі (додаток Д) |

## 2.3. Тріаж знахідок

Тріаж є обов’язковою частиною роботи: кожну знахідку віднесено до істинної (ІП — істинної в межах профілю; ІП* — істинної, але поза профілем) або хибнопозитивної (ХП).

Таблиця 2.3 – Тріаж знахідок Semgrep (23)

| Правило / місце | Шт. | Вердикт | Обґрунтування |
|---|---|---|---|
| SQL у шаблонному рядку: `login.ts:34`, `search.ts:23` (2 правила на кожне місце) | 4 | **ІП** (V1, V2) | Поля `req.body.email` і `req.query.q` вставляються в текст SQL без екранування; безумовно досяжні в Docker |
| `$where`: `showProductReviews.ts:36` | 1 | **ІП** (V3) | Параметр маршруту `id` потрапляє у виконуваний JS-вираз; у Docker «страхується» вимкненим викликом (див. 3.1) |
| `$where`: `trackOrder.ts:18` | 1 | **ІП** (V4) | Аналогічно; страхує регулярний вираз, що діє лише в безпечному режимі |
| `eval` + конкатенація: `userProfile.ts:65` | 2 | **ІП** (V5) | Ім’я користувача виконується як код; гілка вимкнена в Docker |
| `$where`: `chat.ts:150` | 1 | **ХП** | Значення перед конкатенацією проходить `Number()`, рядок ін’єкції неможливий; виправлено лише для єдності стилю |
| `eval`: `captcha.ts:22` | 1 | **ХП** | В `eval` потрапляє вираз із трьох цифр і двох операторів, згенерованих сервером; вхідних даних користувача немає |
| Жорстко закодований секрет: `insecurity.ts:54` | 1 | ІП* | Секрет HMAC у вихідному коді (CWE-798); поза профілем |
| `res.sendFile`: 4 місця | 4 | ІП* | Шляхи формуються з параметрів; частково санітизуються; потребують окремої перевірки (CWE-22) |
| Лістинг каталогів: `server.ts`, 5 місць | 5 | ІП* | Навмисне відкриття `/ftp`, `/support/logs` тощо (CWE-548) |
| Відкрите перенаправлення: `redirect.ts:18` | 2 | ІП* | Перевірка дозволених адрес через `includes` обходиться (CWE-601) |
| Скрипт у шаблоні: `videoHandler.ts:71` | 1 | **ІП** (XSS, A03) | Вміст файлу субтитрів вставляється в `<script>` без екранування (CWE-79); ланцюжок джерела розглянуто в розділі 2.5 |
| B2B-обробник: `routes/b2bOrder.ts:21-23` (`vm`, `notevil`) | 2 | **ІП** (T22) | Рядок клієнта обчислюється як код (CWE-94/95); правилами SAST не розпізнано, знайдено ручним аналізом (розділ 2.5) |

Підсумок: із 23 спрацювань 9 належать до профілю (V1–V5 і XSS у `videoHandler.ts`), 2 — хибнопозитивні (8,7 %), 12 — істинні, але поза профілем (передано в розділ 5). Інструменти не покривають уся поверхню атак: правила Semgrep не розпізнали B2B-обробник, а фронтенд (де V7) поза обсягом SAST, тому ці дві знахідки введено ручним аналізом (розділ 2.5).

Таблиця 2.4 – Тріаж gitleaks (75 спрацювань з історією git за категоріями розташування)

| Категорія | Шт. | Вердикт | Обґрунтування |
|---|---|---|---|
| Тестові файли `test/**` | 58 | ХП | Синтетичні облікові дані й токени навчального застосунку |
| Тестові `*.spec.ts` поза `test/` | 6 | ХП | Синтетичні дані модульних тестів |
| Клієнтські файли `frontend/**` | 4 | ХП | Публічні ідентифікатори сервісів без приватної частини |
| Навчальні дані `data/static/users.yml` | 3 | ІП* | Паролі й TOTP-секрет облікових записів, жорстко закодовані у вихідному коді (CWE-798); облікові записи навчальні, але тип знахідки істинний |
| Серверний код `lib/insecurity.ts:21`, `routes/login.ts:64` | 2 | ІП | Приватний RSA-ключ у вихідному коді та жорстко закодований пароль (CWE-798) |
| Terraform `infrastructure/terraform/networking.tf:171` і `terraform/networking.tf:171` | 2 | ІП* | Обидва шляхи — один і той самий файл; ключ збігається з ключем з `lib/insecurity.ts`, не є плейсхолдером. Інфраструктурний артефакт поза обсягом; не розгортати. Сертифікат `certs/server.crt` відсутній |

Розв’язання двох знахідок, що раніше мали вердикт «не визначено»: ключ у `networking.tf` ідентичний ключу з `lib/insecurity.ts`, отже є істинним секретом у вихідному коді, поза профілем (ІП*). Рекомендовано видалити ключ із репозиторію й ротувати його.

Істинними визнано 7 із 75 спрацювань (9,3 %): 2 ІП (`lib/insecurity.ts`, `routes/login.ts`) і 5 ІП* (`users.yml`, `networking.tf`). Усі 75 знахідок прив’язано до одного коміту `ab1f993`, тому прогін з історією git і без неї дає однаковий результат. Це показує необхідність тріажу: сирий звіт інструмента непридатний до використання.

Тріаж SCA. Усі 52 вразливі пакети розглянуто (повний перелік — додаток Д). У профілі «ін’єкції» — 8 пакетів (sqlite3, sequelize, marsdb, notevil, sanitize-html, htmlparser2, domutils, lodash); поза профілем, але використовуються в коді — 33; не використовуються в runtime — 11. Рішення: усунути — 26, зменшити — 19, прийняти — 7 (ланцюг JWT: express-jwt, jsonwebtoken, jws, jwa, base64url, а також http-proxy-agent і @tootallnate/once). Прийняття JWT-ланцюга обґрунтовано навчальним призначенням цілі: ці версії навмисно зафіксовано для сценарію підробки токена, у реальному застосунку їх слід оновити. Результат `npm audit` до і після виправлень не змінюється (52 → 52), бо виправлення не чіпають залежностей.

## 2.4. Критичні залежності за результатами SCA

Таблиця 2.5 – Пакети з критичною серйозністю за `npm audit` [8]

| Пакет | Діапазон версій | Суть вразливості | Тип | Відношення до профілю |
|---|---|---|---|---|
| marsdb | усі | Command Injection (GHSA-5mrr-rgp6-x4gr) | прямий | **безпосереднє**: драйвер документної БД, що виконує вирази `$where` |
| jsonwebtoken | ≤ 8.5.1 | Обхід перевірки підпису (GHSA-c7hr-j4mj-j2w6) | прямий | ні (автентифікація) |
| handlebars | ≤ 4.7.9 | JS-ін’єкція через AST (GHSA-8r5x-fm3f-whwj) | транзитивний | часткове (шаблонізатор) |
| lodash | ≤ 4.17.20 | Prototype Pollution (GHSA-fvqr-27wr-82fm) | транзитивний | ні |
| hbs | усі | Розкриття чутливої інформації (GHSA-7f5c-rpf4-86p8) | прямий | ні |
| crypto-js | ≤ 4.1.1 | PBKDF2 слабший за заявлений (GHSA-xwcq-pm8m-c4vf) | транзитивний | ні |
| proxy-addr | 1.1.0 – 2.0.7 | Підміна IP через IPv4-mapped IPv6 (GHSA-jqcg-44mw-7w3h) | транзитивний | ні |
| tar | ≤ 8.0.1 | Довільне створення файлів (GHSA-34x7-hfp2-rc4v) | транзитивний | ні |
| pdfkit | 0.9.0 – 0.12.1 | через `crypto-js` | прямий | ні |

Звертає на себе увагу пакет `marsdb`: сама СУБД, що виконує `$where`, має опубліковану вразливість ін’єкції команд. Це означає, що виправлення V3, V4 у коді застосунку (прибрання `$where`) знижує, але не усуває ризик повністю: у довгостроковій перспективі пакет слід замінити підтримуваною СУБД. Відомості про версії та ідентифікатори бюлетенів узято з виводу `npm audit` на момент аналізу; їх актуальність варто перевіряти повторно, оскільки бази бюлетенів змінюються.

## 2.5. Ручний аналіз поза інструментами

Дві знахідки ручним аналізом коду (повний текст — додаток Е). Обидві відносяться до класу A03:2021 і входять до профілю «ін’єкції», тому їх підтримано вердиктом ІП. Жодного експлуатаційного запиту з кодом або витягом даних для них не виконувалось: обидві оцінено лише читанням коду.

**B2B-обробник (`routes/b2bOrder.ts`, загроза T22).** Ендпоінт `POST /b2b/v2/orders` вимагає JWT (`server.ts:454`). Поле `orderLinesData` передається в `vm`-контекст з `notevil` 1.3.3 і обчислюється як JavaScript-код (`b2bOrder.ts:21-23`). У Docker за замовчуванням цей код не виконується: челенджі `rceChallenge` і `rceOccupyChallenge` мають `disabledEnv: [Docker, Heroku]`, а `safetyMode: auto` вимикає їх у контейнері. Вразливий код досяжний лише за `safetyMode: disabled` або поза Docker. CVSS 3.1: `AV:N/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:H` = **8,5 (високий)**. CWE-94/95. Рекомендація: розбирати `orderLinesData` як JSON за схемою з allowlist, а не обчислювати його.

**XSS у субтитрах (`routes/videoHandler.ts:71`, загроза T13).** Вміст файлу субтитрів (`owasp_promo.vtt`) вставляється в `<script>` на сторінці `GET /promotion` без екранування. Джерелом є файл на диску, тож для атаки потрібен запис у цей файл. Ланцюжок перевірено **живо** на стенді (`lab/tests/zipslip.py`, `lab/tests/promotion_xss.mjs`, журнали `reports/live/chain-vuln-auto` і `chain-vuln-disabled`). У режимі `auto` (стандартний Docker) `POST /file-upload` приймає ZIP (`204`), але розпакування не виконується, бо челендж `fileWriteChallenge` має `disabledEnv: [Docker, Heroku]`; маркер на `/promotion` відсутній, діалогів 0. У режимі `disabled` запис у `frontend/dist/.../owasp_promo.vtt` через zip-slip (`../../frontend/...`) виконується, і `alert('RGR-XSS')` спрацьовує на `/promotion`. Отже XSS досяжний лише за `safetyMode: disabled`, так само як V3–V5. CVSS 3.1 для збереженого XSS у браузері відвідувача: `AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` = **6,1 (середній)** (за умови `disabled`). CWE-79, A03:2021. Патча для цього ланцюжка в поточній версії немає; рекомендовано екранувати субтитри та виправити перевірку шляху в `fileUpload.ts`.

# Розділ 3. Ручна перевірка вразливостей

## 3.1. Метод і його межі

Для кожної вразливості виконано чотири дії: (1) трасування потоку даних від маршруту в `server.ts` до небезпечного виклику; (2) аналіз умов, за яких код досяжний у розгортанні Docker (функція `getChallengeEnablementStatus`, `lib/utils.ts`); (3) **жива експлуатація** на власному стенді; (4) повторна перевірка тими самими запитами на виправленому образі. Стенд складається з OWASP Juice Shop 20.5.0 (коміт `ab1f993`) і контейнера-тестувальника в мережі `internal: true` без портів назовні, тож запити не виходять за межі стенда. Атаки виконано скриптами `attacks.py` (HTTP-запити) і `xss.mjs` (браузер Chromium через Playwright). Для кожного запиту записано пару «запит — відповідь» з заголовками, тілом, статусом і часом відповіді. Вердикт визначено за фактичною відповіддю (EXPLOITED / BLOCKED), а не за кодом. Контрольні запити (вхід з хибним паролем, пошук «apple», відгук з рядковим ідентифікатором) виконано в кожному прогоні, щоб відрізнити відмову через вразливість від помилки в запиті.

**Режими.** Образ запущено у двох режимах `challenges.safetyMode`: `auto` (стандартний) і `disabled` (через змінну `NODE_CONFIG` у файлі `docker-compose.disabled.yml`). У режимі `auto` V3–V5 не експлуатуються, у режимі `disabled` — експлуатуються. Це підтверджено журналами і відповідає умові досяжності нижче. Сирі журнали — каталог `rgr/reports/live/` у репозиторії роботи, знімки екрана XSS — `xss-*.png`.

**Обмеження.** Для кожної вразливості взято один навчальний payload, що відтворює вплив з постановки завдання. Затримка V3 (58 с) пояснюється тим, що `sleep(2000)` виконується для кожного з 29 документів колекції `$where`, а не один раз.

**Умова досяжності в Docker.** За налаштуванням `challenges.safetyMode: auto` виклики з `disabledEnv: Docker` вимикаються: V3, V4, V5 у стандартному контейнері захищені перевіркою часу виконання, але код, що виконується в режимі `disabled` (або поза Docker), вразливий. Тому вони оцінені з `AC:H`. V1, V2 і V6 такої умови не мають.

## 3.2. V1. SQL-ін’єкція в автентифікації

**Опис.** Маршрут `POST /rest/user/login` (`server.ts:633`) будує SQL-запит рядком, вставляючи `req.body.email` без екранування:

```
models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}'
  AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL`, ...)
```

**Доказ експлуатованості.** Поле `email` повністю контролюється клієнтом, не проходить жодної перевірки й потрапляє всередину рядкового літерала SQL. Лапка у значенні закриває літерал, тож решта значення інтерпретується СУБД як синтаксис, а не як дані; це змінює умову вибірки й робить можливим обхід перевірки пароля. Хеш пароля, навпаки, обчислюється на сервері й ін’єкції не підлягає. Умови-захисту в Docker немає (виклики `loginAdmin*` не мають `disabledEnv`). Semgrep фіксує знахідку двома незалежними правилами.

**Живий доказ** (журнали `vuln-disabled/V1-login-bypass.txt` і `fixed-disabled/V1-login-bypass.txt`):

```
>>> POST /rest/user/login
{"email": "' OR 1=1--", "password": "x"}
<<< 200 OK   (0,028 с)
{"authentication":{"token":"eyJ0eXAiOiJKV1Qi…","bid":…,"umail":"admin@juice-sh.op"}}
```

Контроль: `{"email": "rgr.student@example.com", "password": "wrong-password"}` → `401 Unauthorized`. Той самий запит до виправленого образу → `401 Unauthorized` (0,138 с).

**Оцінка.** CVSS 3.1: `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` = **9,1 (критичний)**. **CWE-89**; клас A03:2021 OWASP Top 10 [2].

## 3.3. V2. SQL-ін’єкція в пошуку товарів

**Опис.** `GET /rest/products/search?q=...` (`server.ts:639`, `routes/search.ts:23`): параметр `q`, обрізаний до 200 символів, вставляється у два `LIKE`:

```
SELECT * FROM Products WHERE ((name LIKE '%${criteria}%'
  OR description LIKE '%${criteria}%') AND deletedAt IS NULL) ORDER BY name
```

**Доказ.** Обмеження довжини (200) не є санітизацією. Результат запиту серіалізується у відповідь, тому зміна структури запиту дозволяє читати колонки інших таблиць (канал Information disclosure): вразливе місце повертає вибірку клієнту. Це й дає шлях T3 — доступ до хешів MD5 (T9) з таблиці Users. Автентифікація не потрібна.

**Живий доказ** (`vuln-disabled/V2-union-search.txt`):

```
>>> GET /rest/products/search?q=qwert')) UNION SELECT id, email, password, '4', …, '10' FROM Users--
<<< 200 OK   (0,097 с)
{"status":"success","data":[{"id":1,"name":"admin@juice-sh.op","description":"0192023a7bbd73250516f069df18b500","price":"4",…}, {"id":2,"name":"jim@juice-sh.op",…}, …]}
```

У полі `name` опинився email, у полі `description` — MD5-хеш пароля. Контроль `q=apple` повертає звичайний товар. На виправленому образі той самий запит → `200 OK`, `{"status":"success","data":[]}`.

**Оцінка.** `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` = **7,5 (високий)**. **CWE-89**.

## 3.4. V3. NoSQL-ін’єкція `$where` у відгуках

**Опис.** `GET /rest/products/:id/reviews` (`routes/showProductReviews.ts:36`): `db.reviewsCollection.find({ $where: 'this.product == ' + id })`. Оператор `$where` виконує рядок як JavaScript усередині СУБД. У коді визначено глобальну функцію `sleep`, що блокує потік (до 2 с за виклик).

**Доказ.** У режимі, коли виклик `noSqlCommandChallenge` увімкнено, `id = utils.trunc(req.params.id, 40)` — тобто сирий рядок довжиною до 40 символів подається як виконуваний вираз. У безпечному режимі `id = Number(...)`. Оскільки Node.js однопотоковий, виконання блокувального виразу призупиняє обслуговування всіх користувачів (T5, актив A5).

**Живий доказ** (`vuln-disabled/V3-nosql-sleep.txt`, режим `disabled`):

```
>>> GET /rest/products/sleep(2000)/reviews
<<< 200 OK   (58,024 с)
{"status":"success","data":[]}
```

Контроль `GET /rest/products/1/reviews` — `200 OK`, 0,013 с. У режимі `auto` той самий запит відповідає за 0,02 с, тобто затримки немає. На виправленому образі → `400 Bad Request {"error":"Wrong Params"}` (0,006 с).

**Оцінка.** `AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:H` = **6,5 (середній)**. **CWE-943** (також CWE-94).

## 3.5. V4. NoSQL-ін’єкція `$where` у відстеженні замовлення

**Опис.** `GET /rest/track-order/:id` (`routes/trackOrder.ts:18`): `find({ $where: `this.orderId === '${id}'` })`. У безпечному режимі `id` очищується виразом `/[^\w-]+/g`, але за ввімкненого виклику `reflectedXssChallenge` — лише обрізається до 60 символів.

**Доказ.** Самі автори коментують «truncate id to avoid unintentional RCE»: обрізання є єдиним захистом, що підтверджує небезпечність приймальні. Лапка в `id` виходить за межі літерала в JS-виразі. Результат серіалізується (`queryResultToJson`), що додає канал витоку чужих замовлень.

**Живий доказ** (`vuln-disabled/V4-track-order-leak.txt`):

```
>>> GET /rest/track-order/%27%20%7C%7C%20true%20%7C%7C%20%27          (' || true || ')
<<< 200 OK   (0,012 с)
{"status":"success","data":[{"orderId":"5267-fc8ffeb249e1ba67","email":"*dm*n@j**c*-sh.*p","totalPrice":8.96,…}, …]}
```

Повернуто три замовлення інших користувачів; контрольний `GET /rest/track-order/0` повертає один порожній запис. У режимі `auto` санітизація прибирає лапки та пробіли, запит шукає `orderId` зі значенням `true` і не витікає (один запис). На виправленому образі → `{"orderId":"true"}`, чужих замовлень немає.

**Оцінка.** `AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:H` = **7,0 (високий)**. **CWE-943**.

## 3.6. V5. Виконання коду з імені користувача

**Опис.** `GET /profile` (`server.ts:704`, `routes/userProfile.ts:65`): якщо ім’я користувача має вигляд `#{...}`, вміст між дужками передається в `eval(code)`, а результат підставляється у pug-шаблон, який потім компілюється.

**Доказ.** Ім’я користувача задає сам автентифікований користувач, тобто це збережені недовірені дані. Серверний `eval` виконує їх із правами процесу Node.js (у контейнері — користувач 65532), що відкриває доступ до змінних процесу, файлової системи та мережі контейнера. Гілку активує та ж перевірка безпечного режиму, що й у V3, V4.

**Живий доказ** (`vuln-disabled/V5-username-eval.txt`):

```
>>> POST /profile          (Authorization: Bearer …; Cookie: token=…)
{"username": "#{7*7}"}
<<< 302 Found   Set-Cookie: token=…  (у токені username = "#{7*7}")
>>> GET /profile
<<< 200 OK   (0,220 с)
… text-align: center;…>49</p> …
```

Вираз `7*7` обчислено на сервері, у профілі виведено `49`. У режимі `auto` і на виправленому образі у профілі виведено літерал `#{7*7}`.

**Оцінка.** `AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H` = **7,5 (високий)**; без умови режиму (`AC:L`, `S:C`) було б 9,9. **CWE-95**, суміжна CWE-1336 (SSTI).

## 3.7. V6. NoSQL operator injection при оновленні відгуку

**Опис.** `PATCH /rest/products/reviews` (`server.ts:672`, `routes/updateProductReviews.ts`): `update({ _id: req.body.id }, { $set: { message: req.body.message } }, { multi: true })`. Тип `req.body.id` не перевіряється.

**Доказ.** Тіло запиту — JSON, тож `id` може бути не рядком, а об’єктом із оператором порівняння. Такий об’єкт використовується як умова вибірки, а прапорець `multi: true` застосовує зміну до всіх відповідних документів. Достатньо одного автентифікованого облікового запису, щоб змінити текст чужих відгуків (T7). Схожа слабкість (без масового оновлення) є в `likeProductReviews.ts` — виправлена проактивно.

**Живий доказ** (`vuln-disabled/V6-ne-mass-update.txt`):

```
>>> PATCH /rest/products/reviews   (Authorization: Bearer …)
{"id": {"$ne": -1}, "message": "RGR-lab-attack"}
<<< 200 OK   (0,017 с)
{"modified":29,"original":[{"message":"I bought it, would buy again. 5/7","author":"admin@juice-sh.op",…}, …]}
```

Один запит змінив 29 відгуків, зокрема чужі. Контроль з рядковим `id` → `"modified":1`. На виправленому образі → `400 Bad Request {"error":"Wrong Params"}`.

**Оцінка.** `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N` = **6,5 (середній)**. **CWE-943**.

Таблиця 3.1 – Підсумок підтверджених вразливостей

| ID | Місце | CWE | CVSS | Рівень | Умова досяжності в Docker |
|---|---|---|---|---|---|
| V1 | `login.ts:34` | 89 | 9,1 | критичний | безумовна |
| V2 | `search.ts:23` | 89 | 7,5 | високий | безумовна |
| V3 | `showProductReviews.ts:36` | 943 | 6,5 | середній | потребує `safetyMode: disabled` |
| V4 | `trackOrder.ts:18` | 943 | 7,0 | високий | потребує `safetyMode: disabled` |
| V5 | `userProfile.ts:65` | 95 | 7,5 | високий | потребує `safetyMode: disabled` |
| V6 | `updateProductReviews.ts` | 943 | 6,5 | середній | безумовна (автентифікований) |
| V7 | `search-result.component.ts:146` | 79 | 6,1 | середній | безумовна |

## 3.8. V7. DOM XSS у пошуку

**Опис.** Маршрут SPA `/#/search?q=…` (`frontend/src/app/search-result/search-result.component.ts:146`): значення параметра `q` передається в `bypassSecurityTrustHtml` і виводиться через `[innerHTML]`. Angular не санітизує таке значення, тож будь-який HTML з параметра потрапляє в DOM.

**Живий доказ** (`reports/live/vuln-disabled/xss-attack-search.json`, знімок `xss-attack-search.png`):

```
>>> GET /#/search?q=<iframe src="javascript:alert(`xss`)">      (браузер Chromium, Playwright)
<<< DOM: у <span id="searchValue"> з’явився <iframe src="javascript:alert(`xss`)">
    подія dialog: type = "alert", message = "xss"
```

Контроль `q=apple` не викликає жодного діалогу. Alert спрацьовує в обох режимах `safetyMode`, бо XSS у клієнтському коді не залежить від серверної перевірки. На виправленому образі діалогу немає, а елемент не потрапляє в DOM (`payloadInDom: false`).

**Умова досяжності.** Немає: вразливість у клієнтському коді, який поставляється в образі, тож працює в стандартному контейнері.

**Оцінка.** CVSS 3.1: `AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` = **6,1 (середній)**. **CWE-79**; клас A03:2021 OWASP Top 10 [2] охоплює ін’єкцію HTML/JS. У попередній редакції роботи цю знахідку помилково віднесено до знахідок поза профілем.

## 3.9. Зіставлення з класифікаторами

Таблиця 3.2 – Зіставлення вразливостей із CWE, OWASP Top 10:2021 та CAPEC

| ID | CWE | OWASP Top 10:2021 | CAPEC | Порушувана властивість |
|---|---|---|---|---|
| V1 | CWE-89 | A03 Injection | CAPEC-66 SQL Injection | конфіденційність, цілісність |
| V2 | CWE-89 | A03 Injection | CAPEC-66 SQL Injection | конфіденційність |
| V3 | CWE-943 (CWE-94) | A03 Injection | CAPEC-676 NoSQL Injection | доступність |
| V4 | CWE-943 | A03 Injection | CAPEC-676 NoSQL Injection | конфіденційність, цілісність, доступність |
| V5 | CWE-95 | A03 Injection | CAPEC-242 Code Injection | конфіденційність, цілісність, доступність |
| V6 | CWE-943 | A03 Injection (A01 Broken Access Control) | CAPEC-676 NoSQL Injection | цілісність |
| V7 | CWE-79 | A03 Injection | CAPEC-63 Cross-Site Scripting | конфіденційність, цілісність |

Усі сім знахідок належать до класу A03:2021, що узгоджується з профілем варіанта. Для V6 додатково порушено контроль доступу (A01): автентифікований користувач змінює чужі об’єкти. Окремих CVE для вразливостей навчального застосунку не існує — вони є частиною навмисно закладеного набору викликів, тому в таблиці наведено лише CWE; у реальному проєкті для кожної знахідки слід було б перевірити наявність CVE у базах NVD і бюлетенях залежностей.

# Розділ 4. Усунення вразливостей

## 4.1. Виправлення

Виправлення подано патчем `fixes.patch` (додаток Б). Принцип єдиний: розділити код і дані.

Таблиця 4.1 – Виправлення та їх обґрунтування

| ID | Зміна | Чому це усуває причину |
|---|---|---|
| V1 | `sequelize.query(..., { replacements: { email, password } })` з іменованими параметрами; значення приводяться до `String` | Драйвер передає значення окремо від тексту запиту, лапки перестають бути синтаксисом |
| V2 | `LIKE :q` з параметром `%…%` | Те саме для пошуку |
| V3 | `Number(id)` + відповідь 400 для `NaN`; `find({ product: id })` | Умова — структурований фільтр, а не виконуваний JS |
| V4 | `find({ orderId: id })`; очищення `id` застосовується завжди | Прибрано `$where` |
| V5 | Видалено гілку з `eval`; ім’я завжди екранується шаблонізатором (`#{username}`) | Недовірені дані ніколи не виконуються |
| V6 | Перевірка `typeof id === 'string'` та `message`; `multi: false`; аналогічно в `likeProductReviews` | Оператор-об’єкт не потрапляє у фільтр; зміна лише одного документа |
| V7 | `this.searchValue = queryParam` замість `bypassSecurityTrustHtml(queryParam)`; тип поля `string` | Пошуковий рядок більше не позначається як довірений HTML, `[innerHTML]` санітизує його Angular |

Додатково для єдності стилю усунено `$where` у `chat.ts` та `eval` у `captcha.ts` (хибнопозитивні). Вираз капчі тепер обчислюється явною арифметикою з урахуванням пріоритету `*`; перевірено: `4*8+5 = 37`.

V7 виправлено в клієнтському коді (`search-result.component.ts`), тож патч охоплює і фронтенд. Пошук і фільтрація таблиці працюють як раніше: змінилося лише те, що вважається HTML.

Типовий приклад виправлення (V1):

```
- models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND ...`)
+ models.sequelize.query('SELECT * FROM Users WHERE email = :email AND password = :password
+   AND deletedAt IS NULL', { replacements: { email: String(req.body.email ?? ''),
+   password: security.hash(String(req.body.password ?? '')) }, model: UserModel, plain: true })
```

## 4.2. Регресійні тести

Тести `regression/injection.test.mjs` (9 штук, додаток В) читають вихідні тексти маршрутів без коментарів і перевіряють: відсутність інтерполяції в `sequelize.query`, наявність `replacements`, відсутність `$where` і `eval`, наявність перевірки типу та числового ідентифікатора, `multi: false`. Тести запускаються командою `SRC=<каталог> node --test regression/injection.test.mjs` і придатні для включення в конвеєр CI як критерій проходження: якщо небезпечний шаблон повернеться, складання зупиняється.

Поведінкові тести `lab/tests/behavioral.test.mjs` (сім тестів: V1–V6 і DOM XSS) надсилають ті самі запити, що й атаки, і перевіряють, що експлуатації немає. На вразливому образі в режимі `disabled` вони падають усі (0 із 7), у режимі `auto` — чотири (V1, V2, V6, XSS), бо V3–V5 там не експлуатуються і тести проходять. На виправленому образі проходять усі сім тестів в обох режимах. Тести запускаються у контейнері-тестувальнику (`node --test`) і потрапляють у конвеєр разом зі статичними тестами.

## 4.3. Повторний прогін: «до / після»

Таблиця 4.2 – Порівняння результатів до і після виправлень (сирі звіти: `rgr/reports/before`, `rgr/reports/after`, `rgr/reports/live`)

| Показник | До | Після |
|---|---|---|
| Жива експлуатація V1–V6 і XSS, режим `disabled` (відтворено / усього) | 7 / 7 | **0 / 7** |
| Жива експлуатація, режим `auto` (відтворено / усього) | 4 / 7 (V1, V2, V6, XSS) | **0 / 7** |
| Поведінкові регресійні тести, `disabled` (пройдено / усього) | 0 / 7 | **7 / 7** |
| Поведінкові регресійні тести, `auto` (пройдено / усього) | 3 / 7 | **7 / 7** |
| Статичні регресійні тести (пройдено / усього) | 0 / 9 | **9 / 9** |
| Semgrep, правила CI, каталог `routes` (спрацювань) | 7 | **0** |
| Semgrep, повний набір правил, попередній прогін (спрацювань) | 23 | 13 |
| gitleaks з історією git (спрацювань) | 75 | 75 (секрети поза профілем не змінювались) |
| `npm audit` (вразливих пакетів) | 52 | 52 (залежності не змінювались) |

Semgrep за правилами CI (`reports/after/semgrep-ci.json`) не знаходить жодного спрацювання в `routes` після виправлень. Залишкові 13 спрацювань повного набору правил (`semgrep.json`) — істинні знахідки поза профілем із таблиці 2.3 (`sendFile`, лістинг каталогів, відкрите перенаправлення, секрет у коді, скрипт у шаблоні); виправлення їх не торкалися. Доброякісні запити до обох образів повертають однакові результати (додаток Г), отже, виправлення не порушили працездатність.

## 4.4. Обмеження перевірки

Живі атаки покривають по одному навчальному payload на вразливість, тож вони доводять експлуатованість, але не охоплюють усіх варіантів ін’єкції. Поведінкові тести повторюють ті самі запити, тому перевіряють відтворені сценарії, а не весь клас атак. Статичні тести перевіряють текст маршрутів і лишаються швидкою перевіркою у конвеєрі CI. Стенд навмисно вразливий; його не можна запускати поза ізольованою мережею, а режим `safetyMode: disabled` призначено лише для навчальної перевірки V3–V5.

## 4.5. Закріплення результату в конвеєрі CI

Щоб виправлення не «розчинились» під час подальшої розробки, регресійні тести та правила Semgrep запропоновано виконувати на кожен запит на злиття. Критерій проходження: нуль знахідок рівня ERROR у власних правилах і нуль провалених регресійних тестів. Приклад конфігурації GitHub Actions:

```
name: security-gate
on: [pull_request]
jobs:
  sast:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Semgrep (власні правила, блокуємо ERROR)
        run: docker run --rm -v $PWD:/src semgrep/semgrep semgrep scan
             --config /src/semgrep-rules --error --severity ERROR /src/routes
      - name: Регресійні тести
        run: SRC=$PWD node --test regression/injection.test.mjs
  secrets:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: docker run --rm -v $PWD:/src zricethezav/gitleaks detect --source /src
```

Така схема реалізує підхід «зсуву ліворуч»: дефект виявляється на етапі коміту, де вартість його усунення мінімальна. Частка хибнопозитивних (8,7 % для Semgrep і 97 % для необробленого gitleaks) вимагає базової лінії (baseline) та файлу виключень із письмовим обґрунтуванням для кожного пункту, інакше конвеєр блокуватиметься сторонніми знахідками.

# Розділ 5. Рекомендації та план усунення залишкових ризиків

Таблиця 5.1 – План усунення залишкових ризиків

| Пріоритет | Дія | Ризик | Строк | Відповідальний |
|---|---|---|---|---|
| P1 | Винести приватний RSA-ключ і HMAC-секрет із коду в менеджер секретів; ротація ключів | T10 (7,4) | 1 тиждень | розробник / DevOps |
| P1 | Додати інтеграційні тести ін’єкцій (Playwright) до CI та ввімкнути правила Semgrep як блокувальні | V1–V6 | 1 тиждень | розробник |
| P2 | Замінити MD5 на Argon2id або scrypt із сіллю; міграція паролів при наступному вході | T9 (5,9) | 2 тижні | розробник |
| P2 | Оновити критичні залежності (`jsonwebtoken`, `lodash`, `handlebars`, `crypto-js`), замінити непідтримувані (`marsdb`, `hbs`) | T12 | 2 тижні | розробник |
| P2 | Перевірити й виправити `res.sendFile`, лістинг каталогів, відкрите перенаправлення | CWE-22/548/601 | 3 тижні | розробник |
| P3 | Автор відгуку — з сесії; журнал дій над відгуками | T8 (4,3) | 1 місяць | розробник |
| P3 | Узагальнити повідомлення про помилки (без SQL-деталей) | T14 (5,3) | 1 місяць | розробник |
| P3 | Тримати `challenges.safetyMode: enabled` у будь-якому довірчому розгортанні; ніколи не публікувати вразливий образ назовні | V3–V5 | постійно | власник стенда |

Таблиця 5.2 – Динаміка рівнів ризику для знахідок профілю

| ID | Рівень до виправлень | Рівень після виправлень | Причина залишку |
|---|---|---|---|
| V1 | критичний (9,1) | низький | лишається лише ризик нових помилок розробки; закрито тестом |
| V2 | високий (7,5) | низький | те саме |
| V3 | середній (6,5) | низький | `marsdb` лишається вразливим пакетом (див. 2.4) |
| V4 | високий (7,0) | низький | те саме |
| V5 | високий (7,5) | низький | — |
| V6 | середній (6,5) | низький | немає серверної перевірки «автор = власник», див. T8 у плані |

**Загальні рекомендації щодо ін’єкцій.** (1) Усі запити до SQL — лише параметризовані або через ORM-методи (`findOne`, `where`). (2) Для документних БД не використовувати `$where`, `$function` та інші оператори виконання JS; перевіряти тип вхідних значень (рядок, число), не допускати об’єктів із операторами (схема валідації на вході, наприклад zod). (3) Заборонити `eval`, `new Function`, `vm` на недовірених даних правилами лінтера. (4) Мінімальні привілеї облікового запису БД. (5) Критерій проходження конвеєра: нуль знахідок класів CWE-89/943/95.

# Висновки {-}

1. Побудовано модель загроз Juice Shop: DFD з трьома межами довіри і чотирма обробниками (P1–P4), 22 загрози за STRIDE (пріоритетна категорія варіанта — Tampering, 32 %), реєстр ризиків (таблиця 1.3) і дерево атак. Матрицю покриття доповнено так, що кожен потік і елемент DFD розглянуто загрозами. Найвищий ризик — SQL-ін’єкція в автентифікації (CVSS 9,1); найвищий ризик у реєстрі за SCA — marsdb (9,8).
2. Автоматизований аналіз дав 23 знахідки Semgrep, 75 gitleaks і 52 вразливі залежності. Тріаж показав: із 23 спрацювань Semgrep 2 хибнопозитивні, 9 належать до профілю, 12 — істинні поза профілем; із 75 спрацювань gitleaks істинними є 7 (9,3 %); усі 52 пакети розглянуто (додаток Д). Ручним аналізом додано B2B-обробник (T22, 8,5) і XSS у субтитрах (6,1).
3. Живою експлуатацією на власному стенді підтверджено сім вразливостей профілю: V1–V6 (CWE-89, CWE-943, CWE-95) і DOM XSS V7 (CWE-79), з оцінками CVSS 3.1 від 6,1 до 9,1. Для кожної зафіксовано пару «запит — відповідь» або знімок екрана. V3–V5 відтворюються лише в режимі `safetyMode: disabled`, що відповідає умові досяжності в розділі 3.1.
4. Усунено всі сім вразливостей. На виправленому образі всі атаки блоковані в обох режимах; поведінкові тести проходять 7 із 7, а на вразливому образі в режимі `disabled` падають усі. Статичні тести 9/9; Semgrep за правилами CI — 7 → 0. Патч, стенд, тести й сирі звіти — у репозиторії `rgr-bpz-v7-juice-shop`, коміт виправлень `15f2d71`.
5. Залишкові ризики (секрети в коді, MD5, вразливі залежності, відкрите перенаправлення, лістинг каталогів) зведено в пріоритезований план (розділ 5).

# Перелік посилань {-}

1. OWASP Juice Shop v20.5.0 [Електронний ресурс]. – Режим доступу: <https://github.com/juice-shop/juice-shop>.
2. OWASP Top 10:2021 [Електронний ресурс] / OWASP Foundation. – Режим доступу: <https://owasp.org/Top10/>.
3. CWE – Common Weakness Enumeration [Електронний ресурс] / MITRE. – Режим доступу: <https://cwe.mitre.org/>.
4. Common Vulnerability Scoring System v3.1: Specification Document [Електронний ресурс] / FIRST. – Режим доступу: <https://www.first.org/cvss/v3.1/specification-document>.
5. Shostack A. Threat Modeling: Designing for Security. – Indianapolis: Wiley, 2014. – 624 p.
6. Semgrep documentation [Електронний ресурс]. – Режим доступу: <https://semgrep.dev/docs/>.
7. gitleaks: detect hardcoded secrets [Електронний ресурс]. – Режим доступу: <https://github.com/gitleaks/gitleaks>.
8. npm audit [Електронний ресурс] / npm Docs. – Режим доступу: <https://docs.npmjs.com/cli/commands/npm-audit>.
9. Соколовський В. В. Безпека програмного забезпечення. Частина 2: лабораторний практикум. – Київ: КПІ ім. Ігоря Сікорського, 2026.
10. Кримінальний кодекс України, ст. 361–363-1.

# Додатки {-}
Репозиторій роботи (приватний, https://github.com/saszco/rgr-bpz-v7-juice-shop) містить середовище (`rgr/lab`), патч (`rgr/patch/fixes.patch`), тести (`rgr/lab/tests`, `rgr/regression`) і сирі звіти до/після (`rgr/reports`). Коміти: вразливий стан `e4a53a2` (тег `vuln-ab1f993`), виправлення `15f2d71` (тег `fixed-v7`), головний коміт `6fa6aa7`.


## Додаток А. Конфігурації та команди інструментів {-}

Таблиця А.1 – Версії засобів

| Засіб | Версія |
|---|---|
| Semgrep | 1.189.0 |
| gitleaks | 8.30.1 |
| Docker Engine | 29.4.3 |
| Node.js (регресійні тести) | 22.16.0 |
| Juice Shop | 20.5.0 (коміт ab1f993) |

Стенд (`lab/docker-compose.yml`): мережа `labnet` з `internal: true`, порти назовні не публікуються.

```
docker compose up -d --wait target
docker run --rm -v $SRC:/src:ro -v $PWD/semgrep-rules:/rules:ro -v $PWD/out:/out \
  semgrep/semgrep semgrep scan --metrics=off --config /rules --config p/typescript \
  --config p/nodejs --config p/security-audit --json -o /out/semgrep.json \
  /src/routes /src/lib /src/models /src/server.ts
docker run --rm -v $SRC:/src:ro -v $PWD/out:/out zricethezav/gitleaks detect \
  --source /src --no-git --report-format json --report-path /out/gitleaks.json
npm audit --package-lock-only --omit=dev --json
```

Власні правила Semgrep (`semgrep-rules/injection.yml`):

```
rules:
  - id: sequelize-raw-query-template-literal
    languages: [typescript]
    severity: ERROR
    message: "Raw SQL query built with template literal (CWE-89)"
    pattern: $M.sequelize.query(`...${...}...`, ...)
  - id: mongo-where-string-concat
    languages: [typescript]
    severity: ERROR
    message: "NoSQL $where built from string (CWE-943)"
    patterns:
      - pattern-either:
          - pattern: "{ $where: `...${...}...` }"
          - pattern: "{ $where: $A + $B }"
  - id: eval-dynamic-code
    languages: [typescript]
    severity: ERROR
    message: "eval() on dynamic data (CWE-95)"
    pattern: eval($X)
```

## Додаток Б. Патч виправлень {-}

Повний патч — файл `rgr/patch/fixes.patch` (195 рядків) у репозиторії роботи. Фрагмент для V3–V5:

```
- const id = !utils.isChallengeEnabled(challenges.noSqlCommandChallenge) ? Number(req.params.id) : utils.trunc(req.params.id, 40)
+ const id = Number(req.params.id)
+ if (!Number.isFinite(id)) { res.status(400).json({ error: 'Wrong Params' }); return }
- db.reviewsCollection.find({ $where: 'this.product == ' + id })
+ db.reviewsCollection.find({ product: id })

- db.ordersCollection.find({ $where: `this.orderId === '${id}'` })
+ db.ordersCollection.find({ orderId: id })

- username = eval(code)
+ template = template.replace(/_username_/g, '#{username}')
```

Фрагмент для V7 (`search-result.component.ts`):

```
- this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam)
+ this.searchValue = queryParam
```

Фрагмент для V2 (`routes/search.ts`):

```
- models.sequelize.query(`SELECT * FROM Products WHERE ((name LIKE '%${criteria}%' OR description LIKE '%${criteria}%') AND deletedAt IS NULL) ORDER BY name`)
+ models.sequelize.query('SELECT * FROM Products WHERE ((name LIKE :q OR description LIKE :q) AND deletedAt IS NULL) ORDER BY name', { replacements: { q: `%${String(criteria)}%` } })
```

Фрагмент для V6 (`routes/updateProductReviews.ts`):

```
+ if (typeof req.body.id !== 'string' || typeof req.body.message !== 'string') {
+   res.status(400).json({ error: 'Wrong Params' })
+   return
+ }
- { multi: true }
+ { multi: false }
```

## Додаток В. Регресійні тести {-}

```js
// Регресійні тести РГР (варіант 7, Juice Shop): статична перевірка вихідних текстів маршрутів.
// Запуск: SRC=<каталог juice-shop> node --test regression/
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'

const SRC = process.env.SRC
if (!SRC) throw new Error('SRC не задано')
const read = (f) => readFileSync(join(SRC, f), 'utf8')
// прибираємо коментарі, щоб тест не реагував на пояснення в них
const code = (f) => read(f).replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '')

test('V1 login.ts: SQL-запит параметризований (CWE-89)', () => {
  const s = code('routes/login.ts')
  assert.doesNotMatch(s, /sequelize\.query\(\s*`[^`]*\$\{/)
  assert.match(s, /replacements\s*:/)
})
test('V2 search.ts: SQL-запит параметризований (CWE-89)', () => {
  const s = code('routes/search.ts')
  assert.doesNotMatch(s, /sequelize\.query\(\s*`[^`]*\$\{/)
  assert.match(s, /replacements\s*:/)
})
test('V3 showProductReviews.ts: без $where, числовий ідентифікатор (CWE-943)', () => {
  const s = code('routes/showProductReviews.ts')
  assert.doesNotMatch(s, /\$where/)
  assert.match(s, /Number\.isFinite\(id\)/)
})
test('V4 trackOrder.ts: без $where (CWE-943)', () => {
  assert.doesNotMatch(code('routes/trackOrder.ts'), /\$where/)
})
test('V4b chat.ts: без $where (CWE-943)', () => {
  assert.doesNotMatch(code('routes/chat.ts'), /\$where/)
})
test('V5 userProfile.ts: ім’я користувача не виконується через eval (CWE-95)', () => {
  assert.doesNotMatch(code('routes/userProfile.ts'), /\beval\s*\(/)
})
test('V6 captcha.ts: без eval (CWE-95)', () => {
  assert.doesNotMatch(code('routes/captcha.ts'), /\beval\s*\(/)
})

test('V7 updateProductReviews.ts: тип id перевірено, multi вимкнено (CWE-943)', () => {
  const s = code('routes/updateProductReviews.ts')
  assert.match(s, /typeof req\.body\.id !== 'string'/)
  assert.doesNotMatch(s, /multi:\s*true/)
})
test('V8 likeProductReviews.ts: тип id перевірено (CWE-943)', () => {
  assert.match(code('routes/likeProductReviews.ts'), /typeof id !== 'string'/)
})
```

Поведінкові тести (`lab/tests/behavioral.test.mjs`, сім тестів) запускаються проти живого стенда; приклад для V1:

```js
test('V1 вхід: ін’єкція в поле email не видає токен (CWE-89)', async () => {
  const r = await call('POST', '/rest/user/login', { email: "' OR 1=1--", password: 'x' })
  assert.notEqual(r.status, 200, `статус ${r.status}`)
  assert.equal(r.json?.authentication, undefined)
})
```

Результат: вразливе дерево — `pass 0, fail 9`; виправлене — `pass 9, fail 0`.

Поведінкові тести (`lab/tests/behavioral.test.mjs`) запускаються проти живого стенда. Приклад для V1:

```
test('V1 вхід: ін’єкція в поле email не видає токен (CWE-89)', async () => {
  const r = await call('POST', '/rest/user/login', { email: "' OR 1=1--", password: 'x' })
  assert.notEqual(r.status, 200, `статус ${r.status}`)
  assert.equal(r.json?.authentication, undefined)
})
```

Результати: `vuln-disabled` — 0 із 7 пройдено (падають V1–V6 і XSS); `vuln-auto` — 3 із 7 (V3–V5 у `auto` не експлуатуються); `fixed-auto` і `fixed-disabled` — 7 із 7.

## Додаток Г. Результати перевірки стенда {-}

Перевірка ізоляції (з контейнера-тестувальника): ціль відповідає (`200`, версія `20.5.0`); звернення до зовнішньої адреси — `no external route`.

Функціональна перевірка (доброякісні запити), вразливий та виправлений образи:

| Запит | Вразливий | Виправлений |
|---|---|---|
| `GET /rest/products/search?q=apple` | 200, знайдено «Apple Juice» | 200, знайдено «Apple Juice» |
| `GET /rest/products/1/reviews` | 200 | 200 |
| `POST /rest/user/login` (неіснуючий користувач) | 401 | 401 |
| `GET /rest/captcha/` | коректна відповідь (`10-6*4 = -14`) | коректна відповідь (`4*8+5 = 37`) |

Журнал атак (вердикти `attacks.py` і `xss.mjs`; сирі пари «запит — відповідь» у `rgr/reports/live/`):

| ID | Вразливий, `auto` | Вразливий, `disabled` | Виправлений, `auto` | Виправлений, `disabled` |
|---|---|---|---|---|
| V1 вхід | EXPLOITED: токен admin | EXPLOITED: токен admin | BLOCKED: 401 | BLOCKED: 401 |
| V2 UNION | EXPLOITED: email і хеші | EXPLOITED: email і хеші | BLOCKED: порожній набір | BLOCKED: порожній набір |
| V3 sleep | BLOCKED: 0,02 с | EXPLOITED: 58,0 с | BLOCKED: 400 | BLOCKED: 400 |
| V4 track-order | BLOCKED: 1 запис | EXPLOITED: 3 чужі замовлення | BLOCKED | BLOCKED |
| V5 #{7*7} | BLOCKED: виведено «#{7*7}» | EXPLOITED: виведено «49» | BLOCKED: «#{7*7}» | BLOCKED: «#{7*7}» |
| V6 $ne | EXPLOITED: 29 відгуків | EXPLOITED: 29 відгуків | BLOCKED: 400 | BLOCKED: 400 |
| V7 DOM XSS | EXPLOITED: alert «xss» | EXPLOITED: alert «xss» | BLOCKED: без alert | BLOCKED: без alert |
| Контроль (звичайні запити) | 200 / 401 / коректні відповіді | те саме | те саме | те саме |

## Додаток Д. Триаж 52 вразливих npm-пакетів {-}

Проведено триаж усіх 52 вразливих npm-пакетів за npm audit (до виправлень): 8 у профілі ін'єкцій (sqlite3, sequelize, marsdb, notevil, sanitize-html, htmlparser2, domutils, lodash), 33 поза профілем, але використовуються в runtime, 11 не використовуються в runtime. За рішеннями: усунути 26, зменшити 19, прийняти 7. Підсумок за вердиктами: 8 + 33 + 11 = 52; за рішеннями: 26 + 19 + 7 = 52. Перевірка виконана читанням коду та package-lock.json, без експлуатації.

| Пакет | Серйозність | Тип | Діапазон / версія | Advisory | Використання в коді | Вердикт | Рішення |
|---|---|---|---|---|---|---|---|
| crypto-js | critical | транзитивний | <=4.1.1; встановлено: 3.3.0 (crypto-js); fix: pdfkit@0.21.0 (мажорна) | GHSA-xwcq-pm8m-c4vf (2): crypto-js PBKDF2 1,000 times weaker than specified in 1993 and 1.3M ti | Транзитивна залежність pdfkit 0.11.0 (шифрування PDF); функція шифрування в коді не викликається. Fix лише через мажорний pdfkit 0.21.0. | поза профілем, не використовується в runtime | зменшити |
| handlebars | critical | транзитивний | <=4.7.9; встановлено: 4.7.9 (handlebars); fix: немає | GHSA-8r5x-fm3f-whwj (3): Handlebars: JavaScript Injection via AST Type Confusion in compile (by | Рушій hbs (view engine, server.ts:165); шаблони фіксовані (routes/dataErasure.ts:50,107,123). Ввід користувача в compile() не знайдено. Fix немає. | поза профілем, використовується | зменшити |
| hbs | critical | прямий | *; встановлено: 4.2.1 (hbs); fix: немає | GHSA-7f5c-rpf4-86p8 (1): hbs: Insertion of Sensitive Information into Externally-Accessible Fil | View engine Express (server.ts:165, 822); рендеринг фіксованих шаблонів. Fix немає (версія * ), ризик лише при передачі шаблону з користувацьким вводом. | поза профілем, використовується | зменшити |
| jsonwebtoken | critical | прямий | <=8.5.1; встановлено: 0.1.0 (express-jwt/jsonwebtoken); 0.4.0 (jsonwebtoken); fix: jsonwebtoken@9.0.3 (мажорна) | GHSA-c7hr-j4mj-j2w6 (4): Verification Bypass in jsonwebtoken | lib/insecurity.ts:11, routes/verify.ts:8, routes/passkey.ts:9, routes/authenticatedUsers.ts:7. Навчальна ціль JWT-підробки; fix = мажорна 9.x. У продукті замінити. | поза профілем, використовується | прийняти |
| lodash | critical | транзитивний | <=4.17.20; встановлено: 4.18.1 (lodash); 2.4.2 (sanitize-html/lodash); fix: sanitize-html@2.19.0 (мажорна) | GHSA-fvqr-27wr-82fm (4): Prototype Pollution in lodash | Вразлива копія 2.4.2 лише як залежність sanitize-html 1.4.2; основна 4.18.1 поза діапазоном. Фікс через оновлення sanitize-html. | у профілі | зменшити |
| marsdb | critical | прямий | *; встановлено: 0.6.11 (marsdb); fix: немає | GHSA-5mrr-rgp6-x4gr (1): Command Injection in marsdb | NoSQL-сховище data/mongodb.ts:7-10; $where з конкатенацією у routes/trackOrder.ts:18, routes/showProductReviews.ts:36, routes/chat.ts:150. Fix немає; у виправленій версії $where замінюється параметризованими запитами. | у профілі | зменшити |
| pdfkit | critical | прямий | 0.9.0 - 0.12.1; встановлено: 0.11.0 (pdfkit); fix: pdfkit@0.21.0 (мажорна) | через залежності: crypto-js | Генерація PDF routes/order.ts:42-43. Прямий імпорт; fix мажорний 0.21.0. Шифрування PDF (де crypto-js) не викликається. | поза профілем, використовується | зменшити |
| proxy-addr | critical | транзитивний | 1.1.0 - 2.0.7; встановлено: 2.0.7 (proxy-addr); fix: так | GHSA-jqcg-44mw-7w3h (1): proxy-addr vulnerable to IP spoofing via IPv4-mapped IPv6 trust subnet | Транзитивна залежність express (server.ts:372 app.enable("trust proxy")) та express-ipfilter (server.ts:26). Підміна IP обходить фільтр. Fix мінорний. | поза профілем, використовується | усунути |
| tar | critical | транзитивний | <=8.0.1; встановлено: 6.2.1 (sqlite3/tar); fix: sqlite3@6.0.1 (мажорна) | GHSA-34x7-hfp2-rc4v (25): node-tar Vulnerable to Arbitrary File Creation/Overwrite via Hardlink  | Вкладена копія 6.2.1 у sqlite3 (розпакування при install), dev-копія 7.5.22; не в runtime. Критичний, але install-час; оверрайд до 8.x. | поза профілем, не використовується в runtime | зменшити |
| @fastify/busboy | high | транзитивний | <=3.2.1; встановлено: 2.1.1 (@fastify/busboy); fix: так | GHSA-x8mw-p69m-v3mx (2): @fastify/busboy vulnerable to Denial of Service via prototype-named mu | Транзитивна залежність undici; multipart-парсер undici не викликається (завантаження файлів іде через multer). Fix через оновлення undici. | поза профілем, не використовується в runtime | усунути |
| basic-ftp | high | транзитивний | <=6.2.3; встановлено: 5.3.1 (basic-ftp); fix: так | GHSA-c475-qrg2-pj4r (3): basic-ftp: Quadratic-time CPU denial of service in Client.list() Unix  | Транзитивна залежність get-uri (FTP-клієнт у ланцюгу proxy-agent). Fix через оновлення proxy-agent. | поза профілем, використовується | усунути |
| body-parser | high | транзитивний | <1.20.9; встановлено: 1.20.6 (body-parser); fix: так | GHSA-27r3-jxmh-p828 (1): body-parser vulnerable to Denial of Service via trailing bytes after a | Транзитивна залежність express (розбір тіла запиту) та запитів POST/PATCH. Fix мінорний. | поза профілем, використовується | усунути |
| brace-expansion | high | транзитивний | <=1.1.20; встановлено: 1.1.18 (brace-expansion); fix: так | GHSA-q2hr-2g5m-vwhr (3): brace-expansion: Quadratic-time expansion of the `{a},b}` rewrite caus | Лише dev/tooling-ланцюги (minimatch/glob у ESLint, тестах); імпортів у runtime немає. Оверрайд до 1.1.21. | поза профілем, не використовується в runtime | усунути |
| cacache | high | транзитивний | 14.0.0 - 18.0.4; встановлено: 15.3.0 (sqlite3/cacache); fix: sqlite3@6.0.1 (мажорна) | через залежності: tar | Вкладена копія 15.3.0 у sqlite3/make-fetch-happen (install-час); не в runtime. Фікс через оновлення sqlite3 (мажорний). | поза профілем, не використовується в runtime | зменшити |
| compression | high | прямий | <1.8.2; встановлено: 1.8.1 (compression); fix: так | GHSA-vc2v-76pw-4v95 (1): compression vulnerable to Denial of Service via memory leak on prematu | Імпорт server.ts:20 (middleware стиснення). Fix мінорний. | поза профілем, використовується | усунути |
| engine.io | high | транзитивний | <=6.6.12; встановлено: 6.6.11 (engine.io); fix: так | GHSA-v775-f652-7rv6 (2): Socket.IO: Engine.IO DoS via unhandled upgrade error | Транзитивна залежність socket.io (server.ts:789 registerWebsocketEvents). Не в профілі ін'єкцій. Fix без мажорного оновлення. | поза профілем, використовується | усунути |
| ethers | high | прямий | 6.0.0-beta.1 - 6.17.0; встановлено: 6.17.0 (ethers); fix: так | через залежності: ws | Імпорт routes/nftMint.ts:17, routes/web3Wallet.ts:19, routes/checkKeys.ts:9 (web3-челенджі). Fix без мажорного оновлення. | поза профілем, використовується | усунути |
| express-jwt | high | прямий | <=7.7.7; встановлено: 0.1.3 (express-jwt); fix: express-jwt@8.5.1 (мажорна) | GHSA-6g6m-m6h5-w9gf (1): Authorization bypass in express-jwt | Автентифікація lib/insecurity.ts:10 (express-jwt 0.1.3). Навчальна вразливість автентифікації (JWT-челенджі); fix = мажорна 8.x з новим API. У продукті замінити. | поза профілем, використовується | прийняти |
| get-uri | high | транзитивний | 5.0.0 - 8.0.1; встановлено: 8.0.1 (get-uri); fix: так | через залежності: basic-ftp | Транзитивна залежність pac-proxy-agent. Fix через оновлення proxy-agent. | поза профілем, використовується | усунути |
| http-cache-semantics | high | транзитивний | <4.3.0; встановлено: 4.2.0 (sqlite3/http-cache-semantics); fix: так | GHSA-f27v-pv5m-c5g6 (1): http-cache-semantics: improperly matches Vary wildcard values | Вкладена копія 4.2.0 у sqlite3/make-fetch-happen (install-час, кеш npm); не в runtime. Оверрайд до 4.3.0. | поза профілем, не використовується в runtime | зменшити |
| js-yaml | high | прямий | 3.0.0 - 3.15.1; встановлено: 3.15.0 (js-yaml); fix: так | GHSA-5p4m-2wfm-xmqj (2): JS-YAML: Quadratic CPU consumption in !!omap resolution (3.x and 4.x)  | Розбір YAML routes/fileUpload.ts:10 (вхід користувача у vm), routes/vulnCodeFixes.ts:2, routes/vulnCodeSnippet.ts:7. Fix мінорний 3.15.2. | поза профілем, використовується | усунути |
| jws | high | транзитивний | <=3.2.2; встановлено: 0.2.6 (jws); fix: jsonwebtoken@9.0.3 (мажорна) | GHSA-gjcw-v447-2w7q (2): Forgeable Public/Private Tokens in jws | lib/insecurity.ts:12, routes/verify.ts:10, routes/passkey.ts:10 (перевірка JWT-підпису). Навчальна ціль автентифікації; fix через jsonwebtoken 9.x. | поза профілем, використовується | прийняти |
| make-fetch-happen | high | транзитивний | 7.1.1 - 14.0.0; встановлено: 9.1.0 (sqlite3/make-fetch-happen); fix: sqlite3@6.0.1 (мажорна) | через залежності: cacache, http-proxy-agent | Вкладена копія 9.1.0 у sqlite3 (install-час, завантаження prebuild); не в runtime. Оверрайд або оновлення sqlite3. | поза профілем, не використовується в runtime | зменшити |
| moment | high | транзитивний | <=2.30.1; встановлено: 2.0.0 (express-jwt/moment); 2.30.1 (moment); fix: jsonwebtoken@9.0.3 (мажорна) | GHSA-87vv-r9j6-g5qv (4): Regular Expression Denial of Service in moment | Верхня копія 2.30.1 через finale-rest (server.ts, REST-ресурси) та sequelize; вразлива 2.0.0 лише під express-jwt/jsonwebtoken 0.1.0. Оновлення верхньої до 2.31.0 мінорне. | поза профілем, використовується | усунути |
| multer | high | прямий | 2.0.0 - 2.4.0; встановлено: 2.4.0 (multer); fix: так | GHSA-q7qp-rjg7-q26m (1): multer vulnerable to Denial of Service via a pending asynchronous file | Імпорт server.ts:11 (завантаження файлів). Fix мінорний 2.5.x. | поза профілем, використовується | усунути |
| node-gyp | high | транзитивний | <=10.3.1; встановлено: 8.4.1 (sqlite3/node-gyp); fix: sqlite3@6.0.1 (мажорна) | через залежності: make-fetch-happen, tar | Вкладена копія 8.4.1 у sqlite3 (компіляція нативного модуля при install); не в runtime. Фікс через sqlite3 6.x. | поза профілем, не використовується в runtime | зменшити |
| pac-proxy-agent | high | транзитивний | 6.0.0 - 9.1.0; встановлено: 9.1.0 (pac-proxy-agent); fix: так | через залежності: get-uri | Транзитивна залежність proxy-agent (PAC-проксі). Fix мінорний. | поза профілем, використовується | усунути |
| proxy-agent | high | прямий | 6.0.0 - 8.0.2; встановлено: 8.0.2 (proxy-agent); fix: так | через залежності: pac-proxy-agent | Імпорт lib/utils.ts:12, агент створюється :24 і використовується в downloadData :154 (завантаження за URL). Fix мінорний. | поза профілем, використовується | усунути |
| sanitize-html | high | прямий | <=2.18.1; встановлено: 1.4.2 (sanitize-html); fix: sanitize-html@2.19.0 (мажорна) | GHSA-mjxr-4v3x-q3m4 (11): Improper Input Validation in sanitize-html | Санітизація HTML: lib/insecurity.ts:13,58-66 (sanitizeSecure), routes/saveLoginIp.ts:25, lib/challengeUtils.ts:5,65. Фікс лише мажорна 2.19.0, потрібна регресія XSS-тестів. | у профілі | зменшити |
| socket.io-adapter | high | транзитивний | 2.5.2 - 2.5.8; встановлено: 2.5.8 (socket.io-adapter); fix: так | через залежності: ws | Транзитивна залежність socket.io (server.ts:789). Fix без мажорного оновлення. | поза профілем, використовується | усунути |
| sqlite3 | high | прямий | 5.0.0 - 5.1.7; встановлено: 5.1.7 (sqlite3); fix: sqlite3@6.0.1 (мажорна) | через залежності: node-gyp, tar | Драйвер БД Sequelize (models/index.ts:35, dialect sqlite); через нього виконуються SQL-запити з ін'єкціями. Advisory стосується install-ланцюга (node-gyp/tar), fix = мажорна 6.x. | у профілі | зменшити |
| undici | high | транзитивний | <=6.29.0; встановлено: 5.29.0 (undici); fix: так | GHSA-g9mf-h72j-4rw9 (16): Undici has an unbounded decompression chain in HTTP responses on Node. | Транзитивна залежність @ai-sdk/provider-utils (вихідні fetch до LLM у чат-боті). Fix без мажорного оновлення. | поза профілем, використовується | усунути |
| ws | high | транзитивний | 8.0.0 - 8.22.2; встановлено: 8.21.0 (ws); fix: так | GHSA-37g9-w4hg-h9qr (1): ws: Memory exhaustion DoS via unbounded automatic pong responses | Транзитивна залежність engine.io, socket.io-adapter та ethers (WebSocketProvider у routes/nftMint.ts:17, routes/web3Wallet.ts:19). Fix без мажорного оновлення. | поза профілем, використовується | усунути |
| zod | high | прямий | <4.6.6; встановлено: 4.4.3 (zod); fix: так | GHSA-mrhx-c7xc-m3w5 (1): Zod can exhaust memory while validating oversized constrained collecti | Валідація routes/chat.ts:10, lib/config.schema.ts:6. Fix мінорний. | поза профілем, використовується | усунути |
| @ai-sdk/gateway | moderate | транзитивний | 2.0.122 - 2.0.194 / 3.0.160 - 3.0.173; встановлено: 3.0.160 (@ai-sdk/gateway); fix: так | через залежності: @ai-sdk/provider-utils | Транзитивна залежність ai (ланцюг до провайдерів LLM), імпорту в коді немає. Fix без мажорного оновлення. | поза профілем, використовується | усунути |
| @ai-sdk/openai-compatible | moderate | прямий | 1.0.47 - 1.0.65 / 2.0.63 - 2.0.67; встановлено: 2.0.63 (@ai-sdk/openai-compatible); fix: так | через залежності: @ai-sdk/provider-utils | Прямий імпорт routes/chat.ts:9 (createOpenAICompatible). Fix без мажорного оновлення. | поза профілем, використовується | усунути |
| @ai-sdk/provider-utils | moderate | транзитивний | 3.0.31 - 3.0.48 / 4.0.41 - 4.0.45; встановлено: 4.0.41 (@ai-sdk/provider-utils); fix: так | через залежності: undici | Транзитивна залежність ai, @ai-sdk/gateway та @ai-sdk/openai-compatible; використовується чат-ботом. Fix без мажорного оновлення. | поза профілем, використовується | усунути |
| ai | moderate | прямий | 5.0.223 - 5.0.303 / 6.0.238 - 6.0.255 / 7.0.0-beta.0 - 7.0.0-beta.1-gr2m-test; встановлено: 6.0.238 (ai); fix: так | через залежності: @ai-sdk/gateway, @ai-sdk/provider-utils | Чат-бот routes/chat.ts:8 (streamText). Не SQL/XSS-профіль (prompt-injection окремо). Fix без мажорного оновлення. | поза профілем, використовується | усунути |
| base64url | moderate | транзитивний | <3.0.0; встановлено: 0.0.6 (base64url); fix: jsonwebtoken@9.0.3 (мажорна) | GHSA-rvg8-pwq2-xj7q (1): Out-of-bounds Read in base64url | Транзитивна залежність jwa та jws (JWT-ланцюг). Навчальна ціль автентифікації; fix через jsonwebtoken 9.x. | поза профілем, використовується | прийняти |
| domutils | moderate | транзитивний | <=4.0.2; встановлено: 1.1.6 (sanitize-html/domutils); fix: sanitize-html@2.19.0 (мажорна) | GHSA-f3vc-4w2g-4762 (2): domutils: Deeply nested documents overflow the call stack during text  | Транзитивна залежність sanitize-html 1.4.2 (через htmlparser2). Фікс через оновлення sanitize-html. | у профілі | зменшити |
| file-type | moderate | прямий | 13.0.0 - 21.3.0; встановлено: 16.5.4 (file-type); fix: file-type@22.4.0 (мажорна) | GHSA-5v7r-6r5c-r473 (1): file-type affected by infinite loop in ASF parser on malformed input w | Парсинг завантажених файлів routes/profileImageFileUpload.ts:8,23. Fix мажорний (22.x); мітигація: обмеження розміру та типів завантажень. | поза профілем, використовується | зменшити |
| htmlparser2 | moderate | транзитивний | 3.0.0 - 10.1.0; встановлено: 3.3.0 (sanitize-html/htmlparser2); fix: sanitize-html@2.19.0 (мажорна) | через залежності: domutils | Транзитивна залежність sanitize-html 1.4.2 (парсер для санітизації). Фікс через оновлення sanitize-html. | у профілі | зменшити |
| ip-address | moderate | транзитивний | <=10.7.3; встановлено: 10.4.0 (ip-address); fix: так | GHSA-rpw4-54j3-4h4q (5): ip-address: Address6.isLinkLocal() recognizes fe80::/64 rather than fe | Транзитивна залежність socks у ланцюгу proxy-agent (SSRF/перевірка підмереж). Fix мінорний. | поза профілем, використовується | усунути |
| jwa | moderate | транзитивний | <=1.1.5; встановлено: 0.0.1 (jwa); fix: jsonwebtoken@9.0.3 (мажорна) | через залежності: base64url | Транзитивна залежність jws (алгоритми JWT). Навчальна ціль автентифікації; fix через jsonwebtoken 9.x. | поза профілем, використовується | прийняти |
| morgan | moderate | прямий | <=1.12.0; встановлено: 1.11.0 (morgan); fix: так | GHSA-jxfw-x594-9x9m (2): morgan vulnerable to Log Forging via unescaped Unicode line separators | Логування server.ts:10. Log forging не належить до профілю ін'єкцій. Fix мінорний. | поза профілем, використовується | усунути |
| notevil | moderate | прямий | *; встановлено: 1.3.3 (notevil); fix: немає | GHSA-8g4m-cjm2-96wq (1): Sandbox escape in notevil and argencoders-notevil | routes/b2bOrder.ts:9,21-23: safeEval(orderLinesData) з вводом користувача (B2B). Fix немає; у виправленні заміна на парсинг JSON без обчислення виразів. | у профілі | зменшити |
| qs | moderate | транзитивний | 2.2.5 - 6.16.0; встановлено: 6.15.3 (qs); fix: так | GHSA-x5fp-wj9c-mxmx (3): qs array-limit bypass via bracket-key comma parsing | Транзитивна залежність express та body-parser (розбір query/body). Fix мінорний. | поза профілем, використовується | усунути |
| semver | moderate | прямий | 7.0.0 - 7.8.5; встановлено: 7.8.5 (semver); fix: так | GHSA-rfgr-cjwv-66j6 (1): node-semver has Regular Expression Denial of Service (ReDoS) in range  | Старт застосунку lib/startup/validatePreconditions.ts:13, validateDependencies.ts:8. Fix мінорний 7.8.6. | поза профілем, використовується | усунути |
| sequelize | moderate | прямий | 0.0.0-development / >=3.30.1; встановлено: 6.37.8 (sequelize); fix: sequelize@3.30.0 (мажорна) | через залежності: uuid | ORM-шар: routes/search.ts:47 (raw query), routes/verify.ts:7, routes/chat.ts:11 (Op). Advisory через uuid, не через SQL; fix-пропозиція npm (3.30.0) хибна, потрібен override uuid. | у профілі | зменшити |
| uuid | moderate | транзитивний | <11.1.1; встановлено: 8.3.2 (uuid); fix: sequelize@3.30.0 (мажорна) | GHSA-w5hq-g745-h8pq (1): uuid: Missing buffer bounds check in v3/v5/v6 when buf is provided | Транзитивна 8.3.2 у sequelize; Вразливі v3/v5/v6 з буфером не є частиною коду застосунку (повне використання в sequelize не перевірялось). Оверрайд до 11.1.1. | поза профілем, не використовується в runtime | зменшити |
| @tootallnate/once | low | транзитивний | <2.0.1; встановлено: 1.1.2 (@tootallnate/once); fix: sqlite3@6.0.1 (мажорна) | GHSA-vpq2-c234-7xj6 (1): @tootallnate/once vulnerable to Incorrect Control Flow Scoping | Вкладена копія 1.1.2 у http-proxy-agent 4.0.1 (sqlite3); не в runtime. Низька серйозність. | поза профілем, не використовується в runtime | прийняти |
| http-proxy-agent | low | транзитивний | 4.0.1; встановлено: 9.1.0 (pac-proxy-agent/http-proxy-agent); 9.1.0 (proxy-agent/http-proxy-agent); 4.0.1 (sqlite3/http-proxy-agent); fix: sqlite3@6.0.1 (мажорна) | через залежності: @tootallnate/once | Вкладена копія 4.0.1 у sqlite3 (install-ланцюг make-fetch-happen); не імпортується в runtime. Низька серйозність. | поза профілем, не використовується в runtime | прийняти |

## Додаток Е. Ручний аналіз B2B-обробника та XSS у субтитрах {-}

Об'єкт: OWASP Juice Shop v20.5.0, коміт `ab1f993` (`/Users/saszco/Desktop/kpi4_1course/bpz/rgr/work/juice-shop`). Аналіз виконано лише читанням коду. Жодного експлуатаційного запиту з кодом чи витяганням даних не виконувалось. Шляхи до файлів відносно кореня застосунку.

Профіль аудиту: «ін'єкції» (OWASP A03:2021).


### B2B (routes/b2bOrder.ts)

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


### videoHandler.ts:71 (XSS)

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

- Docker за замовчуванням: маршрут `/promotion` і `/file-upload` не вимкнені через `disabledEnv` (перевірено в коді). Ланцюжок (ZIP-запис, потім `GET /promotion`) досяжний без автентифікації, але розпакування вимкнено в Docker (див. живу перевірку нижче).
- Живу перевірку виконано (стенд, `safetyMode: auto` і `disabled`). У `auto` ZIP приймається (`204`), але не розпаковується, XSS не відтворюється. У `disabled` ланцюжок відтворено: `alert('RGR-XSS')` на `/promotion`. Висновок: досяжність визначається `fileWriteChallenge`, а не лише `safetyMode`.

### Оцінка (CVSS 3.1)

Вектор для збереженого XSS, що спрацьовує в браузері відвідувача сторінки `/promotion` (досяжний за `safetyMode: disabled`, перевірено живо):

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
