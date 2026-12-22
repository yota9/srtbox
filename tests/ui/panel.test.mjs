// The pane drawn in Node: our plugin.js with the real components of the installed Hermes Desktop, the fake backend of
// sdk.js and jsdom. Run by check.sh, which builds the bundle. It checks what a person would click, not the looks.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { test } from 'node:test'

const { JSDOM } = createRequire(`${process.env.DESKTOP}/package.json`)('jsdom')
const bundle = readFileSync(process.env.BUNDLE, 'utf8')

async function pane(query = '') {
  const dom = new JSDOM('<!doctype html><html><body><div id="root"></div></body></html>', { runScripts: 'outside-only', pretendToBeVisual: true, url: `http://localhost/${query}` })
  const w = dom.window, errors = []
  Object.assign(w, { structuredClone, ResizeObserver: class { observe() {} unobserve() {} disconnect() {} }, IntersectionObserver: class { observe() {} unobserve() {} disconnect() {} },
    matchMedia: () => ({ matches: false, addEventListener() {}, removeEventListener() {}, addListener() {}, removeListener() {} }) })
  w.HTMLElement.prototype.scrollIntoView = () => {}
  w.HTMLElement.prototype.hasPointerCapture = () => false
  w.HTMLElement.prototype.releasePointerCapture = () => {}
  w.addEventListener('error', e => errors.push(String(e.error?.stack ?? e.message)))
  w.console.error = (...a) => errors.push(a.map(String).join(' '))
  w.eval(bundle)
  const page = {
    w, errors, text: () => w.document.body.textContent,
    until: async (what, ms = 6000) => {
      for (const end = Date.now() + ms; Date.now() < end; await new Promise(r => setTimeout(r, 50))) if (page.text().includes(what)) return
      assert.fail(`not shown: ${what}`)
    },
    button: label => [...w.document.querySelectorAll('button, [role=menuitem]')].find(b => b.textContent.trim() === label) ?? assert.fail(`no button ${label}`),
    click: async label => { page.button(label).click(); await new Promise(r => setTimeout(r, 100)) },
    calls: action => Array.from(w.calls).filter(c => c[1] && (action ? c[1].action === action || c[0].endsWith(action) : true))
  }
  await page.until(query.includes('lang=en') ? 'This chat' : 'Этот чат')
  return page
}

test('the pane shows its sections, in Russian and English, without errors', async () => {
  const ru = await pane()
  for (const t of ['Этот чат', 'Инструкции чата ✓', 'Терминал', 'Вне песочницы', 'MCP-серверы', 'Сеть', 'Папки', 'Процессы чата']) assert.ok(ru.text().includes(t), t)
  assert.deepEqual(ru.errors, [])
  const en = await pane('?lang=en')
  for (const t of ['This chat', 'Chat instructions ✓', 'Terminal', 'Folders and files', 'Add…', 'For all chats (1)']) assert.ok(en.text().includes(t), t)
  assert.deepEqual(en.errors, [])
})

test('chat instructions: a window from This chat, saved as typed', async () => {
  const p = await pane()
  await p.click('Инструкции чата ✓')
  const box = p.w.document.querySelector('textarea')
  assert.equal(box.value, 'Answer briefly.')
  Object.getOwnPropertyDescriptor(p.w.HTMLTextAreaElement.prototype, 'value').set.call(box, 'Write in TypeScript.')
  box.dispatchEvent(new p.w.Event('input', { bubbles: true }))
  await p.click('Сохранить')
  assert.deepEqual(p.calls('instructions').map(c => c[1].value), ['Write in TypeScript.'])
  assert.equal(p.w.document.querySelector('textarea'), null, 'the window closes')
})

test('opened files: only made and changed ones on request', async () => {
  const p = await pane()
  await p.click('Открытые файлы: 4')
  const rows = () => p.w.document.querySelector('[role=dialog]').textContent
  assert.ok(rows().includes('README.md'))
  await p.click('Созданные и изменённые')
  assert.ok(rows().includes('dist/index.html') && rows().includes('изменён командой'))
  assert.ok(!rows().includes('README.md'), 'a file only read is hidden')
})

test('search history: queries, the links each one found, clearing', async () => {
  const p = await pane()
  await p.click('История поиска: 3')
  const box = () => p.w.document.querySelector('[role=dialog]').textContent
  for (const t of ['open-meteo API free forecast', 'ошибка: HTTP 429', 'ничего не найдено', '×2']) assert.ok(box().includes(t), t)
  assert.ok(!box().includes('https://open-meteo.com/en/docs'), 'links are folded')
  await p.click('Результаты: 3')
  assert.ok(box().includes('Weather Forecast API') && box().includes('https://open-meteo.com/en/docs'))
  const clear = [...p.w.document.querySelectorAll('[role=dialog] button')].find(b => b.textContent === 'Очистить список') // refusals have one too
  clear.click()
  await p.until('История поиска: 0')
  assert.deepEqual(p.errors, [])
})

test('an attached file opens for reading, a file only named in the text does not', async () => {
  const p = await pane()
  const file = path => ({ kind: 'file', path, refText: `@file:${path}` })
  const sent = await p.w.send('read @file:/Users/me/typed.txt', [file('/Users/me/Downloads/task.pdf'), file('/Users/me/src/weather-app/a.ts'), { kind: 'image', path: '/Users/me/i.png' }])
  assert.equal(sent.attachments.length, 3, 'the message goes as it was')
  assert.deepEqual(p.calls('attach').map(c => [c[1].path, c[1].mode, c[1].temp, c[1].exact]), [['/Users/me/Downloads/task.pdf', 'ro', undefined, true]])
})

test('a folder or a file is chosen: opens at once for reading, asks first where that could hurt', async () => {
  const p = await pane()
  const attached = () => p.calls('attach').map(c => [c[1].path, c[1].mode, c[1].exact, c[1].session_id])
  const one = (path, more = {}) => ({ path, folder: false, secret: false, link: null, writable: false, ...more })
  const choose = async (path, more = {}) => { p.w.chosen = path && [one(path, more)]; await p.click('Добавить…') }
  await choose(null)
  assert.deepEqual(attached(), [], 'the window was closed')
  await choose('/Users/me/Documents/notes.txt')
  await p.until('~/Documents/notes.txt')
  assert.deepEqual(attached(), [['/Users/me/Documents/notes.txt', 'ro', true, 'local-1']])
  await choose('/Users/me/Documents/notes.txt')
  await choose('/Users/me/src/weather-app', { folder: true, writable: true })
  assert.equal(attached().length, 1, 'already in the list: its rights stay')
  for (const [more, text] of [[{ secret: true }, 'ключи и пароли'], [{ link: '/Users/me/src/weather-app/report.txt' }, 'Вы выбрали ссылку ~/src/weather-app/report.txt'], [{ writable: true }, 'сможет только читать']]) {
    await choose('/Users/me/x/one', more)
    await p.until(text)
    await p.click('Отмена')
    assert.equal(attached().length, 1, text)
  }
  await choose('/Users/me/x/one', { secret: true })
  await p.click('Открыть на чтение')
  assert.equal(attached().length, 2)
  p.w.chosen = [one('/Users/me/m/1.txt'), one('/Users/me/m/.env', { secret: true }), one('/Users/me/m/2', { folder: true }), one('/Users/me/Documents/notes.txt'), one('/Users/me/m/w', { writable: true })]
  await p.click('Добавить…')
  await p.until('Ещё: 1')
  await p.until('~/m/2')
  assert.deepEqual(attached().slice(2).map(a => a[0]), ['/Users/me/m/1.txt', '/Users/me/m/2'], 'the plain ones at once')
  await p.click('Отмена')
  await p.until('сможет только читать')
  assert.ok(!p.text().includes('Ещё: '))
  await p.click('Открыть на чтение')
  assert.deepEqual(attached().slice(4).map(a => a[0]), ['/Users/me/m/w'], 'each is answered for itself')
  await p.until('Добавить…')
  assert.deepEqual(p.errors, [])
})

test('a choice made in one chat never reaches another', async () => {
  const p = await pane()
  let done
  p.w.chosen = new Promise(r => { done = r })
  await p.click('Добавить…')
  p.w.$sid.set('local-2'); p.w.$stored.set('local-2')
  await new Promise(r => setTimeout(r, 200))
  done([{ path: '/Users/me/x/one', folder: false, secret: false, link: null, writable: false }, { path: '/Users/me/x/two', folder: false, secret: false, link: null, writable: false }])
  await new Promise(r => setTimeout(r, 200))
  assert.deepEqual(p.calls('attach').map(c => c[1].session_id), ['local-1', 'local-1'])
  assert.deepEqual(p.errors, [])
})

test('right click on a folder: Finder, copy, mode', async () => {
  const p = await pane()
  const folder = [...p.w.document.querySelectorAll('div')].find(d => d.textContent === '~/src/weather-app')
  folder.dispatchEvent(new p.w.MouseEvent('contextmenu', { bubbles: true, clientX: 10, clientY: 10 }))
  await p.until('Показать в Finder')
  for (const t of ['Скопировать путь', 'Только чтение', 'Чтение и запись']) assert.ok(p.text().includes(t), t)
  await p.click('Показать в Finder')
  assert.deepEqual(p.calls('reveal').map(c => c[1].path), ['/Users/me/src/weather-app'])
})

test('a long command in the history opens and closes, and is copied whole', async () => {
  const p = await pane(), copied = []
  Object.defineProperty(p.w.navigator, 'clipboard', { value: { writeText: async t => { copied.push(t) } } })
  await p.click('История команд: 4')
  await p.until("print('step 1'")
  const arrows = label => [...p.w.document.querySelectorAll(`button[aria-label="${label}"]`)], go = async b => { b.click(); await new Promise(r => setTimeout(r, 150)) }
  assert.equal(arrows('Показать целиком').length, 1, 'only the long one has an arrow')
  assert.ok(!p.text().includes("print('step 40'"))
  const row = () => [...p.w.document.querySelectorAll('button')].find(b => b.textContent.startsWith('python3 - <<'))
  await go(row())
  assert.match(copied[0], /step 40.*\nEOF$/s, 'a closed row copies all of it too')
  await go(arrows('Показать целиком')[0])
  assert.ok(p.text().includes("print('step 40'") && !row().querySelector('.line-clamp-4'))
  assert.equal(p.calls('policy.command').length, 1, 'read once')
  await go(arrows('Свернуть')[0])
  assert.ok(!p.text().includes("print('step 40'") && row().querySelector('.line-clamp-4'))
  assert.deepEqual(p.errors, [])

  const q = await pane()
  q.w.gone = true
  await q.click('История команд: 4')
  await go([...q.w.document.querySelectorAll('button[aria-label="Показать целиком"]')][0])
  assert.ok(q.w.document.getElementById('toast').textContent.includes('уже нет в истории') && !q.text().includes("print('step 40'"))
})

test('a history that dropped older rows shows a plus, and its window names the limit', async () => {
  const p = await pane()
  assert.ok(['История команд: 4', 'История поиска: 3', 'Открытые файлы: 4', 'Посещённые: 3'].every(t => p.button(t)))
  Object.assign(p.w.S, { limit: 40, over: { commands: true, searches: true, opened: true, visits: true } })
  await p.click('Выкл') // any change reads the state again
  await p.until('История команд: 4+')
  assert.ok(['История поиска: 3+', 'Открытые файлы: 4+', 'Посещённые: 3+'].every(t => p.button(t)))
  await p.click('История команд: 4+')
  await p.until('последние 40.')
  assert.deepEqual(p.errors, [])
})
