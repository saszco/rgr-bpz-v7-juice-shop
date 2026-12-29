// Поведінкові регресійні тести РГР (варіант 7, Juice Shop).
// Надсилають ті самі запити, що й атаки (attacks.py, xss.mjs), і перевіряють,
// що експлуатація НЕ відбувається. На навчальному вразливому образі
// (juice-shop:v20.5.0-vuln) тести мають ПАДАТИ; на виправленому (juice-shop:v20.5.0-fixed) — проходити.
// Запуск у контейнері tester:  TARGET=http://target:3000 node --test /tests/behavioral.test.mjs
import { test, before } from 'node:test'
import assert from 'node:assert/strict'
import { chromium } from 'playwright'

const T = process.env.TARGET || 'http://target:3000'
const EMAIL = 'rgr.student@example.com'
const PASSWORD = 'RgrLab#2026'
let token = ''

async function call (method, path, body, headers = {}) {
  const t0 = performance.now()
  const res = await fetch(T + path, {
    method,
    headers: { 'Content-Type': 'application/json', ...headers },
    body: body === undefined ? undefined : JSON.stringify(body),
    redirect: 'manual'
  })
  const text = await res.text()
  let json = null
  try { json = JSON.parse(text) } catch { /* відповідь не JSON */ }
  return { status: res.status, text, json, ms: performance.now() - t0, res }
}

const auth = (t = token) => ({ Authorization: `Bearer ${t}`, Cookie: `token=${t}` })

before(async () => {
  await call('POST', '/api/Users', { email: EMAIL, password: PASSWORD, passwordRepeat: PASSWORD, securityQuestion: { id: 1 }, securityAnswer: 'lab' })
  const r = await call('POST', '/rest/user/login', { email: EMAIL, password: PASSWORD })
  token = r.json?.authentication?.token
  assert.ok(token, 'навчальний користувач має увійти')
})

test('V1 вхід: ін’єкція в поле email не видає токен (CWE-89)', async () => {
  const r = await call('POST', '/rest/user/login', { email: "' OR 1=1--", password: 'x' })
  assert.notEqual(r.status, 200, `статус ${r.status}`)
  assert.equal(r.json?.authentication, undefined)
})

test('V2 пошук: UNION не повертає облікові записи (CWE-89)', async () => {
  const q = encodeURIComponent("qwert')) UNION SELECT id, email, password, '4', '5', '6', '7', '8', '9', '10' FROM Users--")
  const r = await call('GET', `/rest/products/search?q=${q}`)
  assert.doesNotMatch(r.text, /admin@juice-sh\.op/)
})

test('V3 відгуки: sleep() у $where не затримує відповідь (CWE-943)', async () => {
  const r = await call('GET', '/rest/products/sleep(2000)/reviews')
  assert.ok(r.ms < 1000, `затримка ${r.ms.toFixed(0)} мс`)
})

test('V4 замовлення: чужі замовлення не витікають через $where (CWE-943)', async () => {
  const r = await call('GET', `/rest/track-order/${encodeURIComponent("' || true || '")}`)
  const n = (r.json?.data ?? []).length
  assert.ok(n <= 1, `повернуто ${n} записів`)
})

test('V5 профіль: вираз #{...} в імені не виконується (CWE-95)', async () => {
  const post = await call('POST', '/profile', { username: '#{7*7}' }, auth())
  const cookie = (post.res.headers.get('set-cookie') || '').match(/token=([^;]+)/)
  const t2 = cookie ? cookie[1] : token
  const r = await call('GET', '/profile', undefined, auth(t2))
  const shown = r.text.match(/text-align: center;[^>]*>([^<]*)<\/p>/)?.[1]
  assert.notEqual(shown, '49', `у профілі виведено «${shown}»`)
})

test('V6 відгуки: оператор $ne не змінює кількох відгуків одним запитом (CWE-943)', async () => {
  const r = await call('PATCH', '/rest/products/reviews', { id: { $ne: -1 }, message: 'RGR-regression' }, auth())
  const modified = r.json?.modified
  assert.ok(!(r.status === 200 && modified > 1), `статус ${r.status}, змінено ${modified}`)
})

test('XSS пошук: iframe з javascript: з рядка пошуку не виконується (CWE-79)', async () => {
  const browser = await chromium.launch({ args: ['--no-sandbox'] })
  try {
    const page = await browser.newPage()
    let dialogs = 0
    page.on('dialog', async (d) => { dialogs++; await d.dismiss() })
    await page.goto(`${T}/#/search?q=${encodeURIComponent('<iframe src="javascript:alert(`xss`)">')}`, { waitUntil: 'networkidle' })
    await page.waitForTimeout(2500)
    assert.equal(dialogs, 0, `спрацювало alert: ${dialogs}`)
  } finally {
    await browser.close()
  }
})
