// Браузерна перевірка: чи спрацьовує alert зі вмісту субтитрів на /promotion. Лише для labnet.
import { chromium } from 'playwright'
import { mkdirSync, writeFileSync } from 'node:fs'
const T = process.env.TARGET || 'http://target:3000'
const out = process.argv[2]; mkdirSync(out, { recursive: true })
const browser = await chromium.launch({ args: ['--no-sandbox'] })
const page = await browser.newPage()
const dialogs = []
page.on('dialog', async (d) => { dialogs.push({ type: d.type(), message: d.message() }); await d.dismiss() })
await page.goto(`${T}/promotion`, { waitUntil: 'networkidle' })
await page.waitForTimeout(2500)
await page.screenshot({ path: `${out}/promotion-xss.png` })
writeFileSync(`${out}/promotion-xss.json`, JSON.stringify({ url: `${T}/promotion`, dialogs }, null, 2))
await browser.close()
console.log(`promotion dialogs: ${dialogs.length}`)
