# РГР «Безпека програмного забезпечення», варіант 7: OWASP Juice Shop v20.5.0

Вихідний код Juice Shop (upstream коміт `ab1f993`, MIT) з виправленнями профілю «ін'єкції».

- тег `vuln-ab1f993` (коміт `e4a53a2`) — вразливий стан, дерево = upstream `ab1f993`;
- тег `fixed-v7` (коміт `15f2d71`) — виправлення;
- `main` (HEAD) — вихідний стан виправлень плюс каталог `rgr/` зі стендом, тестами й звітами.

Дерева файлів ідентичні вихідному локальному репозиторію (перевірено за blob-хешами). Хеші в сирих звітах `reports/before` і `reports/after` (gitleaks, Semgrep) зняті з локального репозиторію до перебудови історії: `ab1f993` відповідає `e4a53a2`, `e47bb86` — `15f2d71`.

## Що всередині

| Каталог / файл | Зміст |
|---|---|
| `patch/fixes.patch` | Повний патч `ab1f993..fixed-v7` (9 маршрутів + пошук у фронтенді) |
| `lab/` | Ізольований стенд: `docker-compose.yml` (мережа `internal: true`, без опублікованих портів), `docker-compose.disabled.yml` (challenges.safetyMode: disabled), `run_all.sh` |
| `lab/tests/attacks.py` | Навчальні атаки V1–V6 (пари «запит — відповідь», вердикт) |
| `lab/tests/xss.mjs` | DOM XSS у пошуку (Playwright, знімки екрана) |
| `lab/tests/behavioral.test.mjs` | Поведінкові регресійні тести: надсилають ті самі запити й перевіряють, що експлуатації немає |
| `regression/injection.test.mjs` | Статичні регресійні тести (текст маршрутів, 9 перевірок) |
| `semgrep-rules/injection.yml` | Правила Semgrep для профілю ін'єкцій |
| `reports/before`, `reports/after` | Сирі звіти інструментів до і після виправлень (gitleaks з історією, Semgrep, npm audit) |
| `reports/live/<образ>-<режим>/` | Сирі журнали атак (запит, відповідь, затримка), вердикти, результати поведінкових тестів, знімки XSS |

## Відтворення

Потрібні Docker і Node.js (для локальної перевірки). Збірка образів:

```sh
# вразливий образ: тег vuln-ab1f993
git checkout vuln-ab1f993 && docker build -t juice-shop:v20.5.0-vuln .
# виправлений образ: тег fixed-v7
git checkout fixed-v7 && docker build -t juice-shop:v20.5.0-fixed .
```

Повний прогін (атаки, DOM XSS, поведінкові тести) для однієї пари «образ — режим»:

```sh
cd rgr/lab
sh run_all.sh vuln auto        # вразливий, safetyMode: auto (за замовчуванням)
sh run_all.sh vuln disabled    # вразливий, safetyMode: disabled (V3–V5)
sh run_all.sh fixed auto
sh run_all.sh fixed disabled
```

Скрипт піднімає лише контейнер `target` і `tester` у мережі без виходу назовні. Атаки виконуються з контейнера `tester` (`python3 /tests/attacks.py`, `node xss.mjs`, `node --test behavioral.test.mjs`).

**Обмеження.** Стенд призначено лише для навчальних цілей. Не запускати `docker-compose.disabled.yml` поза ізольованою мережею.

## Очікувані результати

- Вразливий образ, `auto`: V1, V2, V6 і DOM XSS відтворюються; V3–V5 заблоковані (`disabledEnv: Docker`).
- Вразливий образ, `disabled`: відтворюються V1–V6 і DOM XSS; поведінкові тести падають (0 з 7).
- Виправлений образ, будь-який режим: усі атаки блоковані; поведінкові тести проходять (7 з 7).
