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
