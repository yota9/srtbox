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

const section = (p, title) => [...p.w.document.querySelectorAll('section')].find(s => s.textContent.startsWith(title))
const box = (p, title, i = 0) => section(p, title).querySelectorAll('input')[i]
// The first On/Ask/Off switch of a section.
const shown = (p, title) => section(p, title).querySelector('button[aria-pressed=true]').textContent
const turns = async (p, title, to) => {
  for (let i = 0; i < 60 && shown(p, title) !== to; i++) await new Promise(r => setTimeout(r, 50))
  assert.equal(shown(p, title), to)
}

test('closed files refused without asking: a checkbox', async () => {
  const p = await pane(), label = 'Отказывать в доступе к закрытым файлам без вопроса'
  const box = () => [...p.w.document.querySelectorAll('label')].find(l => l.textContent === label).querySelector('input')
  assert.equal(box().checked, false)
  for (const want of [true, false]) {
    box().click()
    for (let i = 0; i < 60 && box().checked !== want; i++) await new Promise(r => setTimeout(r, 50))
    assert.equal(box().checked, want)
  }
  assert.deepEqual(p.calls('refuse_files').map(c => c[1].value), [true, false])
})

test('commands after web content: a checkbox that warns before it is set', async () => {
  const p = await pane()
  assert.equal(shown(p, 'Терминал'), 'Спрашивать')
  box(p, 'Терминал').click()
  await p.until('Не спрашивать о командах после чтения веба?')
  assert.deepEqual(p.calls('quiet'), [], 'nothing changes before the answer')
  await p.click('Отмена')
  assert.deepEqual(p.calls('quiet'), [])
  box(p, 'Терминал').click()
  await p.until('Не спрашивать о командах после чтения веба?')
  await p.click('Разрешить без вопросов')
  await turns(p, 'Терминал', 'Вкл')
  box(p, 'Терминал').click()
  await turns(p, 'Терминал', 'Спрашивать')
  assert.deepEqual(p.calls('quiet').map(c => c[1].value), [true, false], 'clearing it needs no answer')
})

test('network: a warning before the modes that open it, and search follows', async () => {
  const p = await pane()
  const mode = label => [...section(p, 'Сеть').querySelectorAll('label')].find(l => l.textContent === label).querySelector('input').click()
  const modes = () => p.calls('net_mode').map(c => c[1].value)
  mode('Все, кроме запрещённых')
  await p.until('Открыть этому чату все сайты, кроме запрещённых?')
  assert.deepEqual(modes(), [])
  await p.click('Открыть сайты')
  mode('Все сайты')
  await p.until('Открыть этому чату все сайты?')
  await p.click('Открыть все сайты')
  assert.deepEqual(modes(), ['blacklist', 'all'])
  mode('Все, кроме запрещённых')
  await p.until('Сеть')
  assert.deepEqual(modes(), ['blacklist', 'all', 'blacklist'], 'narrower than before: no warning')
  assert.deepEqual([...section(p, 'Поиск в интернете').querySelectorAll('button')].slice(0, 3).map(b => b.textContent), ['Вкл', 'Спрашивать', 'Выкл'])
})

test('network: opening it to all chats warns too', async () => {
  const p = await pane()
  const mode = label => [...section(p, 'Сеть').querySelectorAll('label')].find(l => l.textContent === label).querySelector('input').click()
  const forAll = () => [...section(p, 'Сеть').querySelectorAll('button')].find(b => b.textContent === 'Сделать режимом для всех') // MCP servers have one too
  const shared = () => p.calls('common_net_mode').map(c => c[1].value)
  mode('Все сайты')
  await p.until('Открыть этому чату все сайты?')
  await p.click('Открыть все сайты')
  forAll().click()
  await p.until('Открыть всем чатам все сайты?')
  assert.deepEqual(shared(), [], 'nothing changes before the answer')
  await p.click('Отмена')
  assert.deepEqual(shared(), [])
  forAll().click()
  await p.until('Открыть всем чатам все сайты?')
  await p.click('Открыть все сайты')
  assert.deepEqual(shared(), ['all'])
  assert.deepEqual(p.calls('net_mode').map(c => c[1].value), ['all'], 'the chat itself is not changed again')
})

test('sites of all chats: a checkbox turns one off in this chat', async () => {
  const p = await pane()
  const box = site => [...p.w.document.querySelectorAll('input[type=checkbox]')].find(i => i.getAttribute('aria-label')?.startsWith(`${site}:`))
  const here = () => p.calls('site_here').map(c => [c[1].list, c[1].host, c[1].on])
  await p.click('Списки сайтов: белый 1, чёрный 1')
  assert.deepEqual([box('github.com').checked, box('ads.example.com').checked], [true, true])
  box('github.com').click()
  await p.until('для всех чатов, в этом отключён')
  assert.equal(box('github.com').checked, false)
  box('ads.example.com').click()
  await p.until('Списки сайтов: белый 0, чёрный 0')
  box('github.com').click()
  await p.until('Списки сайтов: белый 1, чёрный 0')
  await p.click('Доверенные: 2')
  await p.until('Доверенные сайты')
  assert.equal(box('pypi.org'), undefined, 'a site of this chat only has no box')
  box('registry.npmjs.org').click()
  await p.until('Доверенные: 1')
  assert.deepEqual(here(), [['allow', 'github.com', false], ['deny', 'ads.example.com', false], ['allow', 'github.com', true], ['trusted', 'registry.npmjs.org', false]])
})

test('safe MCP servers: a list in a window', async () => {
  const p = await pane()
  await p.click('Доверенные: 1 из 2')
  await p.until('Доверенные MCP-серверы')
  const boxes = () => [...p.w.document.querySelectorAll('[role=dialog] input[type=checkbox]')]
  assert.deepEqual(boxes().map(b => b.checked), [true, false])
  boxes()[1].click()
  await p.until('Доверенные: 2 из 2')
  boxes()[0].click()
  await p.until('Доверенные: 1 из 2')
  assert.deepEqual(p.calls('safe_mcp').map(c => [c[1].name, c[1].id, c[1].value]), [['docs-search', 'b', true], ['notes', 'a', false]])
  p.w.S.mcp[0].known = false
  boxes()[1].click()
  await p.until('Доверенные: 0 из 2')
  assert.deepEqual(boxes().map(b => b.disabled), [true, false], 'a server nobody knows the address of')
})

test('a question about the Mac: only Deny and Allow', async () => {
  const p = await pane()
  const answer = p.w.ask({ kind: 'mac', target: 'notifications', detail: './listener' })
  await p.until('Открыть чату «Уведомления между программами (IPC)»?')
  const buttons = () => [...p.w.document.querySelectorAll('[role=dialog] button')].filter(b => ['Запретить', 'Разрешить', 'Этому чату', 'Всем чатам', 'На 10 минут'].includes(b.textContent))
  assert.deepEqual(buttons().map(b => b.textContent), ['Запретить', 'Разрешить'])
  while (buttons()[1].disabled) await new Promise(r => setTimeout(r, 50))
  buttons()[1].click()
  assert.equal((await answer).choice, 'chat')
})

test('MCP after web content: asks, and a checkbox stops that', async () => {
  const p = await pane()
  const mcp = () => section(p, 'MCP-серверы')
  const on = () => [...mcp().querySelectorAll('button')].filter(b => b.textContent === 'Вкл')[0]
  assert.equal(shown(p, 'MCP-серверы'), 'Спрашивать')
  on().click() // it is on already: the click means "without asking"
  await p.until('Не спрашивать об MCP-серверах после чтения веба?')
  await p.click('Отмена')
  assert.deepEqual([p.calls('quiet_mcp'), p.calls('mcp'), p.calls('trust')], [[], [], []])
  box(p, 'MCP-серверы').click()
  await p.until('Не спрашивать об MCP-серверах после чтения веба?')
  await p.click('Разрешить без вопросов')
  await turns(p, 'MCP-серверы', 'Вкл')
  box(p, 'MCP-серверы').click()
  await turns(p, 'MCP-серверы', 'Спрашивать')
  assert.deepEqual(p.calls('quiet_mcp').map(c => c[1].value), [true, false])
  assert.deepEqual(p.calls('quiet'), [])
})

test('the mark is removed only by its own button', async () => {
  const p = await pane()
  assert.ok(section(p, 'Этот чат').textContent.includes('Чат читал веб: terminal → wttr.in'))
  assert.equal(p.text().split('terminal → wttr.in').length, 2, 'the reason stands in one place')
  const button = text => [...section(p, 'Терминал').querySelectorAll('button')].find(b => b.textContent === text)
  button('Вкл').click() // on, but asking after web content
  await p.until('Не спрашивать о командах после чтения веба?')
  await p.click('Отмена')
  assert.deepEqual([p.calls('trust'), p.calls('quiet')], [[], []])
  await p.click('Снять пометку…')
  await p.until('Снять пометку о чужом тексте?')
  assert.deepEqual(p.calls('trust'), [], 'nothing before the answer')
  await p.click('Снять пометку')
  await turns(p, 'Терминал', 'Вкл')
  await turns(p, 'MCP-серверы', 'Вкл')
  assert.equal(p.calls('trust').length, 1)
  const gone = [...section(p, 'Этот чат').querySelectorAll('button')].find(b => b.textContent === 'Снять пометку…')
  assert.equal(gone.closest('div[style]').style.visibility, 'hidden', 'its place is kept')
})

test('text of an MCP server is not called the web', async () => {
  const p = await pane()
  p.w.S.taint = { tool: 'MCP notes', at: Date.now() / 1000 }
  box(p, 'Этот чат').click() // any change brings the new state
  await p.until('Чужой текст: MCP notes')
  assert.ok(!p.text().includes('Чат читал веб'))
})

test('web search: On, Ask, Off', async () => {
  const p = await pane()
  for (const text of ['Спрашивать', 'Вкл', 'Выкл']) { [...section(p, 'Поиск в интернете').querySelectorAll('button')].find(b => b.textContent === text).click(); await p.until('Поиск в интернете') }
  assert.deepEqual(p.calls('search').map(c => c[1].value), ['approve', 'on', 'off'])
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

test('a click on a process shows its output as it comes, and keeps it after the end', async () => {
  const p = await pane(), row = name => [...p.w.document.querySelectorAll('button')].find(b => b.getAttribute('aria-label') === `Показать вывод: ${name}`)
  assert.equal([...p.w.document.querySelectorAll('button[aria-label^="Показать вывод"]')].length, 2, 'execute_code has none')
  row('npm run build').click()
  await p.until('vite build')
  p.w.S.printed[11] += 'built in 2.31s'
  await p.until('built in 2.31s')
  assert.ok(p.text().includes('Работает'))
  p.w.S.jobs = p.w.S.jobs.filter(j => j.id !== 11); p.w.S.printed[11] += ' last words'; p.w.S.exits[11] = '0'
  await p.until('Завершён: выполнена, код 0')
  await p.until('last words')
  const n = p.calls('policy.output').length
  await new Promise(r => setTimeout(r, 1500))
  assert.equal(p.calls('policy.output').length, n, 'asked no more')
  p.w.document.querySelector('[role=dialog]').dispatchEvent(new p.w.KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))
  await new Promise(r => setTimeout(r, 300))
  row('cd /Users/me/src/weather-app && npm run dev -- --port 5173').click()
  await p.until('Пока ничего не напечатано')
  assert.deepEqual(p.errors, [])
})

test('the command history: the output while it is kept, and how a background command ended', async () => {
  const p = await pane(), button = name => [...p.w.document.querySelectorAll('[role=dialog] button')].find(b => b.getAttribute('aria-label') === `Показать вывод: ${name}`)
  await p.click('История команд: 4')
  await p.until('в фоне: ошибка, код 1')
  assert.ok(button('npm run build') && !button('git status'), 'only where it is kept')
  p.w.S.commands.find(c => c.id === 'dev').ended = ''
  await p.until('в фоне: остановлена')
  button('npm run build').click()
  await p.until('error TS2322')
  await p.until('Завершён: ошибка, код 2')
  p.w.document.activeElement.dispatchEvent(new p.w.KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))
  await new Promise(r => setTimeout(r, 300))
  assert.ok(!p.text().includes('error TS2322') && p.text().includes('git status'), 'back to the list')
  assert.deepEqual(p.errors, [])
})
