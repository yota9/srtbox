// srtbox: the "Rights" pane and the marks on chats. Loaded uncompiled by Hermes Desktop, hence jsx() calls.
// Every change goes to the Python half (plugin.srtbox.policy.*), which validates it; this file decides nothing.
import {
  atom, Button, Codicon, COMPOSER_AREAS, ConfirmDialog, ContextMenu, ContextMenuContent, ContextMenuItem, ContextMenuSeparator,
  ContextMenuTrigger, Dialog, DialogContent,
  DialogDescription, DialogFooter, DialogHeader, DialogTitle, EmptyState, host, Input, PALETTE_AREA, queryClient, SegmentedControl,
  SESSION_ROW_AREAS, STATUSBAR_AREAS, Textarea, Tip, usePluginI18n, useQuery, useValue
} from '@hermes/plugin-sdk'
import { useEffect, useRef, useState } from 'react'
import { jsx, jsxs } from 'react/jsx-runtime'

const KEY = 'srtbox'
const div = (className, ...children) => jsxs('div', { className, children })
const muted = 'text-xs text-(--ui-text-tertiary)'

// Language: Russian when Hermes speaks Russian, English otherwise. Hermes tells the active locale through the plugin's
// own bundle, which holds one key; every root component reads it, so a switch of language re-renders the pane.
// The plugin's setting `language` (auto, en, ru) wins; the Python half sends it with every answer.
let LANG = /^ru\b/i.test(globalThis.navigator?.language ?? '') ? 'ru' : 'en'
let HERMES = null
const T = (ru, en) => (LANG === 'ru' ? ru : en)
const $forced = atom('auto')
const pick = forced => { LANG = forced === 'ru' || forced === 'en' ? forced : HERMES ?? LANG }
const force = value => { if (value === 'auto' || value === 'ru' || value === 'en') $forced.set(value) }
const useLang = () => {
  const t = typeof usePluginI18n === 'function' ? usePluginI18n(KEY) : null
  const got = t?.('lang')
  if (got === 'ru' || got === 'en') HERMES = got
  pick(useValue($forced))
  return LANG
}

const SWITCH = () => [{ id: 'on', label: T('Вкл', 'On') }, { id: 'approve', label: T('Спрашивать', 'Ask') }, { id: 'off', label: T('Выкл', 'Off') }]
const NET = () => [
  ['off', T('Выключена', 'Off'), T('Закрыты и команды, и чтение страниц, и поиск', 'Commands, page reading and search are all closed')],
  ['whitelist', T('Только разрешённые', 'Allowed sites only'), T('Открыт только белый список, остальное закрыто без вопросов. Поиск по умолчанию выключен', 'Only the allow list is open, the rest is closed without asking. Search is off by default')],
  ['manual', T('Вручную', 'Ask per site'), T('О каждом новом сайте Hermes спросит в окне', 'Hermes asks about every new site in a window')],
  ['blacklist', T('Все, кроме запрещённых', 'All but blocked'), T('Закрыт только чёрный список', 'Only the block list is closed')],
  ['all', T('Все сайты', 'All sites'), T('Порты этого компьютера и устройства домашней сети открываются отдельно', 'Ports of this computer and home network devices are opened separately')]
]

const call = (name, sessionId, params = {}, ...timeout) =>
  host.request(`plugin.srtbox.policy.${name}`, { ...params, ...(sessionId ? { session_id: sessionId } : {}) }, ...timeout)

// The chat the user has not started yet. Its rights are kept under the name Hermes itself gives to the chat being
// prepared: "New chat" changes that name, a restart or a look at another chat does not. The SDK does not offer it.
const draftName = () => {
  try {
    return localStorage.getItem('hermes.desktop.freshDraftKey') || '__new__'
  } catch {
    return '__new__'
  }
}
const draftKey = () => [KEY, 'policy', 'draft', draftName()]

// Hermes only lists a folder attached from outside the project, or refuses it. Attaching is a wish to show it, so ask.
const openAttachedFolders = async message => {
  const attached = (message.attachments ?? []).filter(a => a.kind === 'folder' && a.path?.startsWith('/'))
  if (!attached.length || !$hosts.get().length) return message
  const sessionId = host.state.focusedSessionId.get()
  const where = { cwd: host.state.cwd.get(), ...(sessionId ? {} : { draft: draftName() }) }
  const opened = []
  try {
    const found = await call('check', sessionId, { ...where, paths: attached.map(a => a.path) })
    for (const folder of found.closed) {
      const answer = await askHere({ kind: 'attached', target: folder.path, options: [{ path: folder.path, folder: true }], mode: 'ro', secret: folder.secret, home: found.home, project: found.project, taint: false })
      if (!['temp', 'chat', 'all'].includes(answer.choice)) continue
      await call('change', sessionId, answer.choice === 'all'
        ? { ...where, action: 'common_folder', path: folder.path, mode: answer.mode, exact: true }
        : { ...where, action: 'attach', path: folder.path, mode: answer.mode, temp: answer.choice === 'temp', exact: true })
      opened.push({ path: folder.path, raw: folder.raw, mode: answer.mode })
    }
  } catch (e) {
    host.notify({ kind: 'error', title: T('Папка не открыта', 'Folder not opened'), message: reason(e) })
  }
  if (!opened.length) return message
  void queryClient.invalidateQueries({ queryKey: [KEY] })
  const note = opened.map(f => T(`[Открыта папка ${f.path}: ${f.mode === 'rw' ? 'чтение и запись' : 'только чтение'}]`, `[Folder opened ${f.path}: ${f.mode === 'rw' ? 'read and write' : 'read only'}]`)).join('\n')
  const rest = message.attachments.filter(a => !(a.kind === 'folder' && opened.some(f => f.raw === a.path)))
  return { ...message, attachments: rest, text: message.text.trim() ? `${message.text}\n\n${note}` : note }
}

// A file the user attached to the message opens to the chat for reading, that file alone: Hermes gives the model its text, or
// only its name (a PDF, a large file), and the model may want to read it. Taken from the attachment and never from the text of a
// message: Hermes writes messages too, and a command could print a reference there. A failure leaves the file closed.
const openAttachedFiles = async message => {
  const files = (message.attachments ?? []).filter(a => a.kind === 'file' && a.path?.startsWith('/')).map(a => a.path)
  if (!files.length) return
  const sessionId = host.state.focusedSessionId.get()
  const where = { cwd: host.state.cwd.get(), ...(sessionId ? {} : { draft: draftName() }) }
  try {
    const found = (await call('check', sessionId, { ...where, files })).files ?? []
    for (const path of found) await call('change', sessionId, { ...where, action: 'attach', path, mode: 'ro', exact: true })
    if (found.length) void queryClient.invalidateQueries({ queryKey: [KEY] })
  } catch (e) {
    host.notify({ kind: 'error', title: T('Файл не открыт', 'File not opened'), message: reason(e) })
  }
}

// Runs on every send. Marks the session created next as the one those rights are for. Hermes sends the message anyway
// if this throws, so when picked rights cannot be handed over, the message is held back instead.
const beforeSend = async original => {
  await openAttachedFiles(original)
  const message = await openAttachedFolders(original)
  if (host.state.focusedSessionId.get() || host.state.focusedStoredSessionId.get()) return message
  try {
    await call('change', null, { draft: draftName(), action: 'arm' })
  } catch (e) {
    if (queryClient.getQueryData(draftKey())?.draft?.set) {
      host.notify({ kind: 'error', title: T('Сообщение не отправлено', 'Message not sent'), message: T(`Не удалось передать права новому чату: ${reason(e)}`, `Could not hand the rights to the new chat: ${reason(e)}`) })
      return null
    }
  }
  return message
}

// The gateway wraps a plugin's own message; show that and not the wrapper.
const reason = error => String(error?.data?.detail ?? error?.message ?? error).replace(/^\w*Error: /, '')

const ago = at => {
  const min = Math.max(0, Math.floor((Date.now() / 1000 - at) / 60))
  return min < 1 ? T('только что', 'just now') : min < 120 ? T(`${min} мин назад`, `${min} min ago`) : T(`${Math.floor(min / 60)} ч назад`, `${Math.floor(min / 60)} h ago`)
}

const lasts = at => {
  const min = Math.max(0, Math.floor((Date.now() / 1000 - at) / 60))
  return min < 1 ? T('меньше минуты', 'under a minute') : min < 120 ? T(`${min} мин`, `${min} min`) : T(`${Math.floor(min / 60)} ч`, `${Math.floor(min / 60)} h`)
}

const till = at => `${T('до', 'until')} ${new Date(at * 1000).toLocaleTimeString(LANG, { hour: '2-digit', minute: '2-digit' })}`

// Nothing in the panel may change height when a switch is moved: what comes and goes keeps its place (`aside`), texts stay.
// Section texts show on hovering the title, so more fits in height.
// shown: a hint too important to hide (the sandbox is off, broken settings).
function Section({ title, hint, aside, children, shown = false }) {
  const head = jsx('h3', { className: `text-sm font-medium${hint && !shown ? ' cursor-help' : ''}`, children: title })
  return jsxs('section', {
    className: 'flex flex-col gap-1.5 border-b border-(--ui-stroke-secondary) px-3 py-2 last:border-b-0',
    children: [div('flex flex-col gap-0.5',
      div('flex items-center justify-between gap-2', hint && !shown ? jsx(Tip, { label: hint, children: head }) : head, aside),
      shown && div(muted, hint)), children]
  })
}

// A click copies the whole of what the row is about: a command, a site, a full path (the title may be shortened).
const copy = async text => {
  try {
    await navigator.clipboard.writeText(text)
    host.notify({ kind: 'success', title: T('Скопировано', 'Copied'), message: text.length > 80 ? `${text.slice(0, 80)}…` : text })
  } catch (e) {
    host.notify({ kind: 'error', title: T('Не скопировано', 'Not copied'), message: reason(e) })
  }
}

const Copyable = ({ text, children, className = '' }) => jsx('button', {
  type: 'button', title: `${T('Скопировать', 'Copy')}: ${text}`, onClick: () => copy(text), 'aria-label': `${T('Скопировать', 'Copy')}: ${text}`,
  className: `w-full cursor-pointer rounded text-left hover:bg-(--chrome-action-hover) ${className}`, children: children ?? text
})

// on: a rule of all chats, with a checkbox for whether this chat follows it.
// onOpen: a click on the text opens more about it.
function Row({ title, note, warn, children, copyText, on, onToggle, locked, onOpen, openLabel }) {
  const boxed = on !== undefined
  if (onOpen) {
    return div('flex min-w-0 items-center gap-2', jsxs('button', {
      type: 'button', title: openLabel, onClick: onOpen, 'aria-label': `${openLabel}: ${title}`, className: 'min-w-0 flex-1 cursor-pointer rounded text-left hover:bg-(--chrome-action-hover)',
      children: [jsx('div', { className: 'text-xs break-all', children: title }), note && jsx('div', { className: muted, children: note })]
    }), children)
  }
  return jsxs(boxed ? 'label' : 'div', { className: `flex min-w-0 items-center gap-2${boxed && !locked ? ' cursor-pointer' : ''}`, children: [
    boxed && jsx('input', { type: 'checkbox', className: 'accent-(--ui-accent)', checked: on, disabled: locked, onChange: () => onToggle(!on), 'aria-label': `${title}: ${T('действует в этом чате', 'applies in this chat')}` }),
    div('min-w-0 flex-1', copyText ? jsx(Copyable, { text: copyText, className: 'text-xs break-all', children: title }) : jsx('div', { className: `text-xs break-all${on === false ? ' line-through opacity-60' : ''}`, children: title }) /* whole path: rights are given by it */,
      note && jsx('div', { className: warn ? 'text-xs text-(--ui-text-secondary)' : muted, children: note })),
    children] })
}

// How many rows a history has; the plus: older ones were dropped.
const tally = (rows, over) => `${rows.length}${over ? '+' : ''}`

// What marked the chat. An MCP server may never have been on the web, but its text is as foreign.
const cause = ({ tool }) => `${/^(MCP|kanban) /.test(tool) ? T('Чужой текст', 'Text of others') : T('Чат читал веб', 'The chat read the web')}: ${tool}`

const small = (label, onClick, variant = 'secondary', aria) =>
  jsx(Button, { size: 'xs', variant, onClick, 'aria-label': aria, children: label })

function SwitchRow({ name, title, hint, state, change, confirmOn }) {
  const [asking, setAsking] = useState(false)
  return jsxs(Section, {
    title, hint,
    children: [
      jsx(SegmentedControl, {
        options: SWITCH(), value: state.value,
        onChange: value => (value === 'on' && confirmOn && state.value !== 'on' ? setAsking(true) : change({ action: name, value }))
      }),
      confirmOn && jsx(ConfirmDialog, {
        open: asking, onClose: () => setAsking(false), title: confirmOn.title, description: confirmOn.text, confirmLabel: T('Разрешить без вопросов', 'Allow without asking'),
        cancelLabel: T('Отмена', 'Cancel'), destructive: true, dismissOnConfirm: true, onConfirm: () => change({ action: name, value: 'on' })
      })
    ]
  })
}

function McpServer({ server: s, wary, change }) { // wary: after web content a server that is on asks; answers the click on "On"
  const [asking, setAsking] = useState(null) // the action that waits for a yes
  const set = (action, value) => change({ action, name: s.name, id: s.id, value })
  const pick = (action, value) => (value === 'on' && s[action === 'mcp' ? 'value' : 'common'] !== 'on' ? setAsking(action) : set(action, value))
  return div('flex min-w-0 flex-col gap-1',
    div('flex items-center justify-between gap-2', jsx('div', { className: 'min-w-0 break-all text-xs', children: s.name }),
      jsx('span', { className: 'shrink-0', style: { visibility: s.value === s.common ? 'hidden' : 'visible' }, children: small(T('Сделать режимом для всех', 'Make it the mode for all'), () => pick('common_mcp', s.value), 'text') })),
    div(`${muted} break-all`, `${s.where}${s.live ? '' : T(' · не подключён', ' · not connected')}`),
    jsx(SegmentedControl, { options: SWITCH(), value: wary && s.value === 'on' ? 'approve' : s.value, onChange: value => (wary && s.value === 'on' && value === 'on' ? wary() : pick('mcp', value)) }),
    jsx(ConfirmDialog, {
      open: asking !== null, onClose: () => setAsking(null),
      title: T(`Не спрашивать о сервере «${s.name}»${asking === 'common_mcp' ? ' ни в одном чате' : ''}?`, `Stop asking about the server “${s.name}”${asking === 'common_mcp' ? ' in every chat' : ''}?`),
      description: T(`Агент сможет всё, что умеет этот сервер. Так будет ${asking === 'common_mcp' ? 'во всех чатах, где вы не выбрали другое' : 'в этом чате, пока вы не вернёте переключатель'}.${wary ? ' Но в чате есть чужой текст, поэтому сервер пока будет спрашивать: это отключает галочка над списком.' : ''}`,
        `The agent will be able to do whatever this server can. This holds ${asking === 'common_mcp' ? 'in every chat where you have not chosen otherwise' : 'in this chat until you move the switch back'}.${wary ? ' The chat holds text of others, so the server will still ask for now: the checkbox above the list turns that off.' : ''}`),
      confirmLabel: T('Разрешить без вопросов', 'Allow without asking'), cancelLabel: T('Отмена', 'Cancel'), destructive: true, dismissOnConfirm: true, onConfirm: () => set(asking, 'on')
    }))
}

// For all chats: where a server takes its text from does not depend on the chat.
function McpServers({ servers, taint, quiet, change }) {
  const [open, setOpen] = useState(false)
  const [asking, setAsking] = useState(false)
  const wary = Boolean(taint) && !quiet
  return jsxs(Section, {
    title: T('MCP-серверы', 'MCP servers'), hint: T('Пускать ли агента к серверу в этом чате. Сеть и папки ниже их не ограничивают. Серверы из настроек Hermes включены, пока вы не решите иначе, а о серверах из .mcp.json проекта Hermes спрашивает. После чтения веба спрашивает и о включённых. Выключенный до первого сообщения модель не видит, и он не занимает контекст. Если выключить позже, вызовы закроются сразу, а описание в этом чате останется. Совсем отключить сервер можно в настройках MCP самого Hermes.', 'Whether the agent may use the server in this chat. The network and folders below do not limit them. Servers from Hermes’ settings are on unless you choose otherwise; those from a project’s .mcp.json are asked about. After web content the ones that are on ask too. One turned off before the first message is not shown to the model and takes no context. Turned off later, its calls close at once, but its description stays in this chat. A server can be turned off entirely in Hermes’ own MCP settings.'),
    children: [
      jsx('div', { children: small(`${T('Доверенные', 'Trusted')}: ${servers.filter(s => s.safe).length} ${T('из', 'of')} ${servers.length}`, () => setOpen(true)) }),
      jsxs('label', { className: 'flex items-start gap-2 text-sm cursor-pointer', title: T('Когда чат прочитал страницу, искал в интернете или получил ответ сервера не из доверенных, вызовы MCP-серверов требуют подтверждения. С галочкой не требуют. Режим «Спрашивать» спрашивает всегда.', 'Once the chat has read a page, searched the web or got an answer from a server that is not trusted, calls to MCP servers need confirmation. With the checkbox they do not. The “Ask” mode always asks.'), children: [
        jsx('input', { type: 'checkbox', className: 'mt-0.5 accent-(--ui-accent)', checked: Boolean(quiet), onChange: () => (quiet ? change({ action: 'quiet_mcp', value: false }) : setAsking(true)) }),
        T('Не спрашивать об MCP после веба', 'Do not ask about MCP after the web')] }),
      ...servers.map(s => jsx(McpServer, { server: s, wary: wary ? () => setAsking(true) : null, change }, s.name)),
      jsx(ConfirmDialog, {
        open: asking, onClose: () => setAsking(false), title: T('Не спрашивать об MCP-серверах после чтения веба?', 'Stop asking about MCP servers after reading the web?'),
        description: T('На страницах и в результатах поиска могут быть скрытые инструкции. Включённые MCP-серверы в этом чате будут вызываться без подтверждения, даже если вызов подсказала страница. Сервер, который умеет отправлять или менять данные, сделает это без вопроса.',
          'Pages and search results may hold hidden instructions. MCP servers that are on will be called in this chat without confirmation even if a page suggested the call. A server that can send or change data will do so without asking.'),
        confirmLabel: T('Разрешить без вопросов', 'Allow without asking'), cancelLabel: T('Отмена', 'Cancel'), destructive: true, dismissOnConfirm: true, onConfirm: () => change({ action: 'quiet_mcp', value: true })
      }),
      jsx(Window, {
        open, onClose: () => setOpen(false), title: T('Доверенные MCP-серверы', 'Trusted MCP servers'),
        hint: T('В ответе сервера может быть чужой текст со скрытыми инструкциями, поэтому он ставит чату пометку: команды и вызовы MCP начинают требовать подтверждения. Отметьте серверы, которые чужого текста не приносят, например ваши заметки: после них пометки не будет. Но если чат прочитает что-то ещё, спрашивать будут и о доверенных. Доверенные серверы доступны и фоновым задачам, пока те не читали веб. Действует во всех чатах. Если программа или адрес сервера изменятся, отметку нужно поставить заново.',
          'A server’s answer may carry text of strangers with hidden instructions, so it marks the chat: commands and MCP calls then need confirmation. Tick the servers that bring no such text, for example your own notes: they leave no mark. If the chat reads something else, trusted servers are asked about too. Background tasks may use trusted servers too, until they read web content. This applies to all chats. If a server’s program or address changes, tick it again.'),
        children: div('flex min-w-0 flex-col gap-2', ...servers.map(s => jsxs('label', { className: `flex min-w-0 items-start gap-2 ${s.known === false ? 'opacity-60' : 'cursor-pointer'}`, title: s.known === false ? T('Программа или адрес сервера неизвестны, поэтому доверять ему нельзя: под этим именем может оказаться другой.', 'The server’s program or address is not known, so it cannot be trusted: another one may come under this name.') : undefined, children: [
          jsx('input', { type: 'checkbox', className: 'mt-0.5 accent-(--ui-accent)', disabled: s.known === false, checked: Boolean(s.safe), onChange: () => change({ action: 'safe_mcp', name: s.name, id: s.id, value: !s.safe }) }),
          div('min-w-0', jsx('div', { className: 'break-all text-sm', children: s.name }), div(`${muted} break-all`, s.where))] }, s.name)))
      })
    ]
  })
}

// What commands may learn about this Mac: the kinds of MAC in policy.py. [name, what it is]
const MAC = () => ({
  notifications: [T('Уведомления между программами (IPC)', 'Distributed notifications (IPC)'), T('Сообщения, которые программы macOS рассылают друг другу. Команда сможет и получать их, и отправлять', 'Messages that macOS programs broadcast to each other. A command can both receive and send them')],
  keychain: [T('Системная связка ключей', 'System keychain'), T('Имена известных сетей Wi-Fi, сертификаты. Вашу личную связку это не открывает', 'Names of known Wi-Fi networks, certificates. This does not open your personal keychain')],
  usb: [T('USB-устройства', 'USB devices'), T('Названия, производители и номера подключённых устройств', 'Names, makers and numbers of connected devices')],
  programs: [T('Запущенные программы', 'Running programs'), T('Список программ. Запускать и закрывать их команды не могут', 'The list of programs. Commands cannot start or quit them')]
})

// After text from the internet the terminal asks, whatever the switch says. The switch shows that, and the reason takes the
// place of the hint, which keeps three lines whether or not there is a reason: nothing below moves. "On" takes the mark away.
const INSTRUCTIONS_LIMIT = 8000
function Instructions({ saved, change }) {
  const [open, setOpen] = useState(false)
  const [text, setText] = useState(saved)
  useEffect(() => setText(saved), [saved, open]) // another window saved, another chat is shown, or the window opens anew
  const dirty = text.trim() !== saved
  const save = async value => { if (await change({ action: 'instructions', value })) setOpen(false) }
  return jsxs('span', { className: 'contents', children: [
    small(saved ? T('Инструкции чата ✓', 'Chat instructions ✓') : T('Инструкции чата', 'Chat instructions'), () => setOpen(true), 'secondary',
      saved ? `${T('Инструкции чата', 'Chat instructions')}: ${saved}` : T('Инструкции, которые добавляются к каждому сообщению этого чата', 'Instructions added to every message of this chat')),
    jsx(Window, {
      open, onClose: () => setOpen(false), title: T('Инструкции чата', 'Chat instructions'),
      hint: T('Добавляются к каждому вашему сообщению в этом чате: например, «отвечай кратко» или «пиши код на TypeScript». Субагенты их не получают, «Сбросить настройки» их не трогает. Если изменить или убрать их, модель узнает об этом со следующим сообщением.',
        'Added to every message you send in this chat: for example "answer briefly" or "write the code in TypeScript". Subagents do not get them, and Reset settings keeps them. If you change or remove them, the model is told with your next message.'),
      children: div('flex min-w-0 flex-col gap-2',
        jsx(Textarea, { value: text, rows: 6, maxLength: INSTRUCTIONS_LIMIT, className: 'text-sm', placeholder: T('Нет инструкций', 'No instructions'),
          onChange: e => setText(e.target.value), 'aria-label': T('Инструкции чата', 'Chat instructions') }),
        div('flex flex-wrap items-center gap-1.5',
          small(T('Сохранить', 'Save'), () => save(text), dirty ? 'default' : 'secondary'),
          small(T('Отмена', 'Cancel'), () => setOpen(false), 'text'),
          saved && small(T('Очистить', 'Clear'), () => save(''), 'text'),
          text.length > INSTRUCTIONS_LIMIT * 0.8 && div(muted, `${text.length} / ${INSTRUCTIONS_LIMIT}`)))
    })
  ] })
}

// Why the chat is marked, once for all that follows from it, and the way out. The place is kept, so nothing
// moves when the mark comes or goes.
function Mark({ taint, change }) {
  const [asking, setAsking] = useState(false)
  const what = T('Пометка ставится, когда в чат попадает чужой текст: веб-страница, результаты поиска, ответ MCP-сервера не из доверенных. В нём могут быть скрытые инструкции. Пока она стоит, команды терминала, включённые MCP-серверы, задачи, навыки и память требуют подтверждения, а AGENTS.md и другие защищённые файлы закрыты для записи.',
    'The mark is set when text of others gets into the chat: a web page, search results, an answer of an MCP server that is not trusted. It may carry hidden instructions. While the mark is on, terminal commands, MCP servers that are on, jobs, skills and memory need confirmation, and AGENTS.md and the other protected files are closed for writing.')
  return jsxs('div', { className: 'flex min-w-0 flex-col items-start gap-0.5', style: { visibility: taint ? 'visible' : 'hidden' }, children: [
    jsx(Tip, { label: taint ? `${cause(taint)}, ${ago(taint.at)}. ${what}` : '', children: jsx('div', { className: 'line-clamp-1 h-4 cursor-help break-all text-xs text-(--ui-text-secondary)', children: taint ? cause(taint) : '' }) }),
    jsx(Tip, {
      label: T('Команды, MCP-серверы, задачи, навыки и память перестанут спрашивать, защищённые файлы откроются. Нажимайте, если доверяете тому, что чат прочитал. Сначала будет вопрос.', 'Commands, MCP servers, jobs, skills and memory stop asking, and the protected files open. For when you trust what the chat has read. You will be asked first.'),
      children: small(T('Снять пометку…', 'Remove the mark…'), () => setAsking(true)) }),
    jsx(ConfirmDialog, {
      open: asking && Boolean(taint), onClose: () => setAsking(false), title: T('Снять пометку о чужом тексте?', 'Remove the mark about text of others?'),
      description: taint ? T(`Пометку поставил источник: ${taint.tool}, ${ago(taint.at)}. Без неё команды, MCP-серверы, задачи, навыки и память перестанут спрашивать, а AGENTS.md и другие защищённые файлы откроются для записи. Снимайте, если доверяете тому, что чат прочитал: сам текст в нём останется. Новый чужой текст поставит пометку снова.`,
        `Set by: ${taint.tool}, ${ago(taint.at)}. Without it commands, MCP servers, jobs, skills and memory stop asking, and AGENTS.md and the other protected files open for writing. Remove it if you trust what the chat has read: the text itself stays in the chat. New text of others sets the mark again.`) : '',
      confirmLabel: T('Снять пометку', 'Remove the mark'), cancelLabel: T('Отмена', 'Cancel'), destructive: true, dismissOnConfirm: true, onConfirm: () => change({ action: 'trust' })
    })
  ] })
}

function Terminal({ state, taint, quiet, change }) {
  const [asking, setAsking] = useState(false)
  const asks = taint && !quiet && state.value === 'on'
  const pick = async value => {
    if (value !== 'on' || state.value !== 'on') await change({ action: 'terminal', value })
    if (taint && !quiet && value === 'on') setAsking(true) // on, but still asking: offer the checkbox. The mark is removed on its own
  }
  const from = taint && `${taint.tool}, ${ago(taint.at)}`
  const text = !taint ? T('Команды и execute_code внутри песочницы.', 'Commands and execute_code run inside the sandbox.')
    : quiet ? T(`В чате есть чужой текст (${from}). В нём могли быть скрытые инструкции. Команды идут без вопросов, а задачи, навыки и запись в память требуют подтверждения.`,
      `The chat holds text of others (${from}). It may have carried hidden instructions. Commands run without asking; jobs, skills and memory writes need confirmation.`)
    : T(`${asks ? 'Спрашивает, потому что' : 'Команды, задачи и навыки требуют подтверждения:'} в чате есть чужой текст (${from}). В нём могли быть скрытые инструкции.`,
      `${asks ? 'Asks because' : 'Commands, jobs and skills need confirmation:'} the chat holds text of others (${from}). It may have carried hidden instructions.`)
  return jsxs(Section, {
    title: T('Терминал', 'Terminal'),
    hint: text,
    children: [
      jsx(SegmentedControl, { options: SWITCH(), value: asks ? 'approve' : state.value, onChange: pick }),
      jsxs('label', { className: 'flex items-start gap-2 text-sm cursor-pointer', title: T('Когда чат прочитал страницу или искал в интернете, команды терминала требуют подтверждения. С галочкой не требуют. Режим «Спрашивать» спрашивает всегда.', 'Once the chat has read a page or searched the web, terminal commands need confirmation. With the checkbox they do not. The “Ask” mode always asks.'), children: [
        jsx('input', { type: 'checkbox', className: 'mt-0.5 accent-(--ui-accent)', checked: Boolean(quiet), onChange: () => (quiet ? change({ action: 'quiet', value: false }) : setAsking(true)) }),
        T('Не спрашивать о командах после веба', 'Do not ask about commands after the web')] }),
      jsx(ConfirmDialog, {
        open: asking, onClose: () => setAsking(false), title: T('Не спрашивать о командах после чтения веба?', 'Stop asking about commands after reading the web?'),
        description: T('На страницах и в результатах поиска могут быть скрытые инструкции. Команды терминала в этом чате будут выполняться без подтверждения, даже если их подсказала страница. Папки и сеть останутся ограничены.',
          'Pages and search results may hold hidden instructions. Terminal commands in this chat will run without confirmation even if a page suggested them. The folders and the network stay limited.'),
        confirmLabel: T('Разрешить без вопросов', 'Allow without asking'), cancelLabel: T('Отмена', 'Cancel'), destructive: true, dismissOnConfirm: true, onConfirm: () => change({ action: 'quiet', value: true })
      })
    ]
  })
}

const SCOPE = () => [{ id: 'chat', label: T('Этот чат', 'This chat') }, { id: 'all', label: T('Все чаты', 'All chats') }]
const MODE = () => [{ id: 'ro', label: T('Чтение', 'Read') }, { id: 'rw', label: T('Запись', 'Write') }] // writing includes reading

// trusted: the list of sites whose text does not mark the chat; otherwise the allow or deny list.
function SiteList({ title, hint, verb, own, common, off = [], change, trusted = false, placeholder }) {
  const [text, setText] = useState('')
  const [scope, setScope] = useState('chat')
  const save = trusted
    ? (where, { verb: v, host }) => change({ action: 'trusted_site', verb: v === 'rm' ? 'rm' : 'add', host, scope: where })
    : (where, params) => change({ action: where === 'all' ? 'common_site' : 'net_host', ...params })
  const move = (host, to) => change(trusted ? { action: 'trusted_site', verb: to === 'all' ? 'promote' : 'demote', host } : { action: to === 'all' ? 'promote' : 'demote', host })
  const add = async event => {
    event.preventDefault()
    if (text.trim() && (await save(scope, { verb, host: text.trim() }))) setText('')
  }
  const rows = [...own.map(s => [s.host, 'chat', s.until]), ...common.map(site => [site, 'all'])]
  return jsxs('section', { className: 'flex min-w-0 flex-col gap-2', children: [
    div('flex flex-col gap-0.5', jsx('h3', { className: 'text-sm font-medium', children: title }), div(muted, hint)),
    rows.length ? null : div(muted, T('Список пуст.', 'The list is empty.')),
    ...rows.map(([site, where, until]) => jsx(Row, {
      title: site, ...(where === 'all' && { // the same site on the chat's own list holds either way
        on: own.some(s => s.host === site) || !off.includes(site), locked: own.some(s => s.host === site),
        onToggle: on => change({ action: 'site_here', list: trusted ? 'trusted' : verb, host: site, on })
      }),
      note: where === 'all' ? (off.includes(site) && !own.some(s => s.host === site) ? T('для всех чатов, в этом отключён', 'for all chats, off in this one') : T('для всех чатов', 'for all chats')) : until ? `${T('этот чат', 'this chat')}, ${till(until)}` : T('только этот чат', 'this chat only'),
      children: div('flex gap-1', where === 'chat' ? small(T('Всем чатам', 'All chats'), () => move(site, 'all'), 'text', T(`Перенести ${site} во все чаты`, `Move ${site} to all chats`)) : small(T('Только этому', 'This one only'), () => move(site, 'chat'), 'text', T(`Оставить ${site} только этому чату`, `Keep ${site} for this chat only`)), small(T('Убрать', 'Remove'), () => save(where, { verb: 'rm', host: site }), 'text', `${T('Убрать', 'Remove')} ${site}`))
    }, `${where}:${site}`)),
    jsxs('form', { className: 'flex flex-wrap items-center gap-1.5', onSubmit: add, children: [
      jsx(Input, { value: text, onChange: e => setText(e.target.value), placeholder: placeholder ?? (verb === 'allow' ? 'example.com, localhost:8080, 192.168.1.5' : T('example.com или *.example.com', 'example.com or *.example.com')), 'aria-label': title, className: 'h-7 min-w-40 flex-1 text-xs' }),
      jsx(SegmentedControl, { options: SCOPE(), value: scope, onChange: setScope }),
      jsx(Button, { size: 'xs', variant: 'secondary', type: 'submit', disabled: !text.trim(), children: T('Добавить', 'Add') })
    ] })
  ] })
}

// Ports where the chat may run a server: a right apart from the allow list, given when a command asks for one.
function ServePorts({ ports, change }) {
  return jsxs('section', { className: 'flex min-w-0 flex-col gap-2', children: [
    div('flex flex-col gap-0.5', jsx('h3', { className: 'text-sm font-medium', children: T('Серверы чата', 'Chat servers') }),
      div(muted, T('Порты, где команды чата могут запустить сервер для этого компьютера. Даются ответом на вопрос или командой /sandbox serve <порт>. Когда порт убран, сервер на нём останавливается.', 'Ports where the chat’s commands may run a server for this computer. Given by answering a question or with /sandbox serve <port>. When a port is removed, its server stops.'))),
    ports.length ? null : div(muted, T('Список пуст.', 'The list is empty.')),
    ...ports.map(p => jsx(Row, {
      title: `localhost:${p.port}`, note: p.until ? till(p.until) : T('только этот чат', 'this chat only'),
      children: small(T('Убрать', 'Remove'), () => change({ action: 'serve', verb: 'rm', port: p.port }), 'text', `${T('Убрать', 'Remove')} localhost:${p.port}`)
    }, p.port))
  ] })
}

const TOOL_DID = () => ({ read_file: T('чтение', 'read'), search_files: T('поиск', 'search'), write_file: T('запись', 'write'), patch: T('правка', 'edit'), terminal: T('изменён командой', 'changed by a command') })
const MADE = new Set(['write_file', 'patch', 'terminal'])
const OPENED_SHOW = () => [{ id: 'all', label: T('Все', 'All') }, { id: 'made', label: T('Созданные и изменённые', 'Made and changed') }]
const VIA = () => ({ terminal: T('команда', 'command'), web_extract: T('чтение страницы', 'page read'), vision_analyze: T('картинка', 'image'), video_analyze: T('видео', 'video') })

function Visits({ visits, change }) {
  const trust = (host, scope) => change({ action: 'trusted_site', verb: 'add', host, scope })
  return div('flex min-w-0 flex-col gap-2',
    visits.length ? null : div(muted, T('Пока никуда.', 'Nowhere yet.')),
    ...visits.map(v => jsx(Row, {
      title: v.target, copyText: v.target, note: `${VIA()[v.reason] ?? v.reason} · ${ago(v.at)}${v.count > 1 ? ` · ×${v.count}` : ''}${v.trusted ? T(' · доверенный', ' · trusted') : ''}`,
      children: v.trusted ? null : div('flex gap-1', small(T('Доверять', 'Trust'), () => trust(v.target, 'chat'), 'text', T(`Доверять ${v.target} в этом чате`, `Trust ${v.target} in this chat`)), small(T('Всем чатам', 'All chats'), () => trust(v.target, 'all'), 'text', T(`Доверять ${v.target} во всех чатах`, `Trust ${v.target} in all chats`)))
    }, v.target)),
    visits.length > 0 && jsx('div', { children: small(T('Очистить список', 'Clear the list'), () => change({ action: 'clear_visits' }), 'text') }))
}

function Window({ open, onClose, title, hint, children, style }) {
  return jsx(Dialog, { open, onOpenChange: next => next || onClose(), children: jsxs(DialogContent, { className: 'max-h-[80vh] overflow-y-auto', style, children: [
    jsxs(DialogHeader, { children: [jsx(DialogTitle, { children: title }), jsx(DialogDescription, { children: hint })] }),
    children
  ] }) })
}

function Network({ net, serve, common, trusted, off = {}, visits, over, change }) {
  const [open, setOpen] = useState(false)
  const [trust, setTrust] = useState(false)
  const [seen, setSeen] = useState(false)
  const [wide, setWide] = useState({ id: 'all', action: 'net_mode', open: false }) // a mode that opens the network waits for a yes
  const own = key => net[key].filter(s => s.own)
  // From "all" to "all but blocked" the network gets narrower: nothing to warn about.
  const pick = (action, id, now) => (id !== now && (id === 'all' || id === 'blacklist' && now !== 'all') ? setWide({ id, action, open: true }) : change({ action, value: id }))
  const pickMode = id => pick('net_mode', id, net.mode)
  const everyone = wide.action === 'common_net_mode'
  const mode = NET().find(([id]) => id === net.mode)?.[1]
  return jsxs(Section, {
    title: T('Сеть', 'Network'),
    aside: jsx('span', { style: { visibility: net.mode === common.mode ? 'hidden' : 'visible' }, children: small(T('Сделать режимом для всех', 'Make it the mode for all'), () => pick('common_net_mode', net.mode, common.mode), 'text') }),
    hint: T('Куда могут обращаться команды и чтение страниц. Браузера не касается. Действует со следующего соединения.', 'Where commands and page reading may connect. Does not apply to the browser. Takes effect from the next connection.'),
    children: [
      div('flex flex-col', ...NET().map(([id, label, hint]) => jsxs('label', {
        className: 'flex cursor-pointer items-start gap-2 rounded px-1 py-0.5 hover:bg-(--chrome-action-hover)', title: hint,
        children: [
          jsx('input', { type: 'radio', name: 'srtbox-net', className: 'mt-0.5 accent-(--ui-accent)', checked: net.mode === id, onChange: () => pickMode(id) }),
          jsx('div', { className: 'min-w-0 text-xs', children: label })
        ]
      }, id))),
      jsx(ConfirmDialog, {
        open: wide.open, onClose: () => setWide({ ...wide, open: false }),
        title: wide.id === 'all' ? T(`Открыть ${everyone ? 'всем чатам' : 'этому чату'} все сайты?`, `Open every site to ${everyone ? 'all chats' : 'this chat'}?`)
          : T(`Открыть ${everyone ? 'всем чатам' : 'этому чату'} все сайты, кроме запрещённых?`, `Open every site but the blocked ones to ${everyone ? 'all chats' : 'this chat'}?`),
        description: `${wide.id === 'all' ? T('Команды смогут обращаться к любому сайту без вопросов, а чёрный список перестанет действовать.', 'Commands will reach any site without asking, and the block list stops applying.')
          : everyone ? T('Команды смогут обращаться без вопросов к любому сайту, которого нет в чёрном списке чата.', 'Commands will reach any site that is not on the chat’s block list without asking.')
            : T(`Команды смогут обращаться без вопросов к любому сайту, которого нет в чёрном списке (сейчас в нём: ${net.deny.length}).`, `Commands will reach any site that is not on the block list (${net.deny.length} there now) without asking.`)} ${
          T('Через открытую сеть можно не только скачивать, но и отправлять данные из открытых чату папок.', 'An open network can be used not only to download but also to send data out of the folders open to the chat.')}${everyone ? T(' Так будет во всех чатах, где вы не выбрали другой режим, и в новых.', ' This holds in every chat where you have not chosen another mode, and in new ones.') : ''}`,
        confirmLabel: wide.id === 'all' ? T('Открыть все сайты', 'Open every site') : T('Открыть сайты', 'Open the sites'), cancelLabel: T('Отмена', 'Cancel'), destructive: true, dismissOnConfirm: true,
        onConfirm: () => change({ action: wide.action, value: wide.id })
      }),
      div('flex flex-wrap gap-1.5', small(T(`Списки сайтов: белый ${net.allow.length}, чёрный ${net.deny.length}`, `Site lists: allowed ${net.allow.length}, blocked ${net.deny.length}`), () => setOpen(true)),
        trusted && small(`${T('Доверенные', 'Trusted')}: ${new Set([...trusted.own, ...trusted.common.filter(h => !off.trusted?.includes(h))]).size}`, () => setTrust(true)),
        visits && small(`${T('Посещённые', 'Visited')}: ${tally(visits, over)}`, () => setSeen(true))),
      visits && jsx(Window, {
        open: seen, onClose: () => setSeen(false), title: T('Сайты, к которым обращался этот чат', 'Sites this chat reached'),
        hint: T('Команды и инструменты Hermes. Щелчок по адресу копирует его. Если команда скачала что-то с доверенного сайта, чат не помечается «читал веб». Уже поставленную пометку доверие не снимает.',
          'By commands and Hermes tools. Click an address to copy it. A download by a command from a trusted site does not mark the chat as having read the web. Trusting a site does not remove a mark already set.'),
        children: jsx(Visits, { visits, change })
      }),
      trusted && jsx(Window, {
        open: trust, onClose: () => setTrust(false), title: T('Сайты, которым вы доверяете', 'Sites you trust'),
        hint: T('Если команда скачала что-то с такого сайта, чат не помечается «читал веб», и терминал не начинает спрашивать. Добавляйте только сайты без чужого текста: хранилища пакетов вроде pypi.org, files.pythonhosted.org, registry.npmjs.org. Доступа к сайту это не открывает: для этого белый список.',
          'A download by a command from such a site does not mark the chat as having read the web, so the terminal does not start asking. Add only sites without text written by others: package registries such as pypi.org, files.pythonhosted.org, registry.npmjs.org. This does not open the site: the allow list does that.'),
        children: jsx(SiteList, { title: T('Доверенные сайты', 'Trusted sites'), hint: T('Сайт или все его поддомены: *.example.com.', 'A site, or all its subdomains: *.example.com.'), verb: 'add', trusted: true, own: trusted.own.map(host => ({ host })), common: trusted.common, off: off.trusted, change, placeholder: T('pypi.org или *.pythonhosted.org', 'pypi.org or *.pythonhosted.org') })
      }),
      jsxs(Window, {
        open, onClose: () => setOpen(false), title: T('Списки сайтов', 'Site lists'),
        hint: net.mode === 'off' ? T('Сеть этого чата выключена, поэтому сейчас списки не действуют.', 'The network of this chat is off, so the lists do not apply now.')
          : net.mode === 'all' ? T('В режиме «Все сайты» чёрный список не действует, а белый нужен только для портов и домашних устройств.', 'In “All sites” mode the block list does not apply, and the allow list matters only for ports and home devices.')
          : T(`Режим сети этого чата: «${mode}». Запрет важнее разрешения. Снимите галочку, чтобы общее правило не действовало в этом чате.`, `Network mode of this chat: “${mode}”. Blocking wins over allowing. Untick a rule for all chats to ignore it in this chat.`),
        children: [
          jsx(SiteList, { title: T('Белый список', 'Allow list'), hint: T('Разрешённые сайты, порты этого компьютера (localhost:8080) и устройства домашней сети. Через порт команда получает всё, что умеет программа на нём.', 'Allowed sites, ports of this computer (localhost:8080) and home network devices. Through a port a command gets whatever the program behind it can do.'), verb: 'allow', own: own('allow'), common: common.allow, off: off.allow, change }, 'allow'),
          jsx(ServePorts, { ports: serve, change }, 'serve'),
          jsx(SiteList, { title: T('Чёрный список', 'Block list'), hint: T('Запрещённые сайты. Работает во всех режимах, кроме «Все сайты».', 'Blocked sites. Applies in every mode except “All sites”.'), verb: 'deny', own: own('deny'), common: common.deny, off: off.deny, change }, 'deny')
        ]
      })
    ]
  })
}


// One search: a click on the query copies it, the button shows the links the agent got back.
function Searched({ search: s }) {
  const [open, setOpen] = useState(false)
  const { links = [], found, error } = s.more ?? {}
  const said = error !== undefined ? `${T('ошибка', 'error')}${error ? `: ${error}` : ''}` : found === 0 ? T('ничего не найдено', 'nothing found') : ''
  return div('flex min-w-0 flex-col gap-1',
    jsx(Row, {
      title: s.target, copyText: s.target, note: [s.reason === 'x_search' && 'X', said, ago(s.at), s.count > 1 && `×${s.count}`].filter(Boolean).join(' · '),
      children: links.length > 0 && jsx('span', { className: 'shrink-0', children: small(`${T('Результаты', 'Results')}: ${found}`, () => setOpen(!open), open ? 'secondary' : 'text', `${T('Результаты', 'Results')}: ${s.target}`) })
    }),
    open && div('flex min-w-0 flex-col gap-1 border-l border-(--ui-stroke-secondary) pl-2',
      ...links.map((l, i) => jsx(Copyable, { text: l.url, className: 'text-xs break-all', children: jsxs('span', { children: [l.title && jsx('span', { className: 'block', children: l.title }), jsx('span', { className: `block ${muted}`, children: l.url })] }) }, i)),
      found > links.length && div(muted, T(`Показаны первые ${links.length}.`, `The first ${links.length} are shown.`))))
}

function Search({ state, net, searches, over, limit, change }) {
  const [open, setOpen] = useState(false)
  return jsxs(Section, {
    title: T('Поиск в интернете', 'Web search'),
    hint: T('Агент отправляет любые запросы поисковому сервису Hermes и получает ссылки с отрывками. «Спрашивать» показывает каждый запрос до отправки. В отрывках могут быть скрытые инструкции, поэтому после поиска чат помечается «читал веб». Сами сайты открываются по правилам сети. Поиск меняется вместе с режимом сети: закрывается, когда она выключена или открыта только белому списку, и открывается в остальных режимах. После этого его можно переключить отдельно.', 'The agent sends any queries to Hermes’ search service and gets links with excerpts. “Ask” shows each query before it is sent. Excerpts may hold hidden instructions, so a search marks the chat as having read the web. The sites themselves open by the network rules. Search follows the network mode: it closes when the network is off or open to the allow list only, and opens in the other modes. After that you can switch it separately.'),
    children: [
      jsx(SegmentedControl, { options: SWITCH(), value: state.value, disabled: net.mode === 'off', onChange: value => change({ action: 'search', value }) }),
      searches && jsx('div', { children: small(`${T('История поиска', 'Search history')}: ${tally(searches, over)}`, () => setOpen(true)) }),
      searches && jsx(Window, {
        open, onClose: () => setOpen(false), title: T('Поисковые запросы этого чата', 'Web searches of this chat'),
        hint: T(`Что агент искал в интернете, последние ${limit}, и ссылки, которые он получил. Щелчок по запросу или ссылке копирует их. Повторы собраны в одну строку. Поиск через браузер сюда не попадает.`,
          `What the agent searched the web for, the last ${limit}, and the links it got. Click a query or a link to copy it. Repeats are folded into one row. Searches made in the browser are not listed.`),
        children: div('flex min-w-0 flex-col gap-2',
          searches.length ? null : div(muted, T('Пока ничего.', 'Nothing yet.')),
          ...searches.map(s => jsx(Searched, { search: s }, s.target)),
          searches.length > 0 && jsx('div', { children: small(T('Очистить список', 'Clear the list'), () => change({ action: 'clear_searches' }), 'text') }))
      })
    ]
  })
}

// Hard links: Seatbelt allows by path, so another name of an outside file inside the folder shows that file's contents.
const linksNote = links => !links ? null : !links.complete
  ? div(muted, T('Папка слишком большая: не проверено, есть ли в ней вторые имена файлов снаружи (hardlink).', 'Folder too big: not checked for second names of outside files (hard links).'))
  : links.outside > 0 && jsx('div', {
    className: 'text-xs text-(--ui-text-secondary)', title: links.examples.join('\n'),
    children: T(`⚠ Файлы со вторым именем вне папки (hardlink): ${links.outside}. Агент видит их содержимое, а с записью и меняет его. Например, ${links.examples[0].split('/').pop()}. Удалите лишние ссылки или не открывайте папку.`,
      `⚠ Files with a second name outside the folder (hard links): ${links.outside}. The agent sees their contents, and with writing changes them. For example, ${links.examples[0].split('/').pop()}. Remove the extra links or do not open the folder.`)
  })

// Right click on a path: show it in Finder (the Python half does it, for a path the pane shows), copy it, and for a folder its mode.
function PathMenu({ path, reveal, mode, onMode, children }) {
  if (!path || !reveal) return children
  const item = (icon, label, onSelect, disabled) => jsxs(ContextMenuItem, { onSelect, disabled, children: [jsx(Codicon, { name: icon, size: '0.85rem' }), label] })
  return jsxs(ContextMenu, { children: [
    jsx(ContextMenuTrigger, { asChild: true, children: jsx('div', { className: 'min-w-0', children }) }),
    jsxs(ContextMenuContent, { children: [
      item('folder-opened', T('Показать в Finder', 'Show in Finder'), () => reveal(path)),
      item('copy', T('Скопировать путь', 'Copy path'), () => copy(path)),
      onMode && jsx(ContextMenuSeparator, {}),
      onMode && item(mode === 'ro' ? 'check' : 'blank', T('Только чтение', 'Read only'), () => onMode('ro'), mode === 'ro'),
      onMode && item(mode === 'rw' ? 'check' : 'blank', T('Чтение и запись', 'Read and write'), () => onMode('rw'), mode === 'rw')
    ] })
  ] })
}

function Folder({ path, note, mode, onMode, on, onToggle, locked, children, links, real, reveal }) {
  const name = div('min-w-0 flex-1', jsx('div', { className: `text-xs break-all${on === false ? ' line-through opacity-60' : ''}`, children: path }), note && div(muted, note), linksNote(links))
  return jsx(PathMenu, { path: real, reveal, mode, onMode: onMode && (next => next !== mode && onMode(next)), children: div('flex min-w-0 flex-col gap-1',
    on === undefined ? name : jsxs('label', { className: `flex min-w-0 items-start gap-2${locked ? '' : ' cursor-pointer'}`, children: [
      jsx('input', { type: 'checkbox', className: 'mt-0.5 accent-(--ui-accent)', checked: on, disabled: locked, onChange: () => onToggle(!on), 'aria-label': `${path}: ${T('действует в этом чате', 'applies in this chat')}` }), name] }),
    (onMode || children) && div(`flex flex-wrap items-center gap-1.5${on === undefined ? '' : ' pl-5'}`,
      onMode && jsx(SegmentedControl, { options: MODE(), value: mode, onChange: next => next !== mode && onMode(next), sizing: 'content' }), children)) })
}

const CAREFUL = () => T('Осторожно: здесь обычно хранятся ключи и пароли.', 'Careful: keys and passwords usually live here.')
const GONE = () => T('Недоступно: исчезло или изменилось', 'Unavailable: gone or changed')
const modeName = mode => (mode === 'rw' ? T('чтение и запись', 'read and write') : T('только чтение', 'read only'))
const SYSTEM_NOTES = () => ({
  '/Applications': T('Установленные программы', 'Installed applications'),
  '/opt/homebrew': T('Программы из Homebrew', 'Homebrew programs'),
  '/usr/local': T('Программы, установленные вручную', 'Programs installed by hand'),
  '/Library/Logs': T('Журналы программ и отчёты о сбоях, по умолчанию закрыты', 'Logs of programs and crash reports, closed by default'),
  '/private/var/log': T('Системные журналы, по умолчанию закрыты', 'System logs, closed by default')
})

function Files({ data, change, choose, reveal }) {
  const { files, project, common, draft, home, siblings } = data
  const [asking, setAsking] = useState([]) // chosen, but to be confirmed first, one by one
  const [choosing, setChoosing] = useState(false)
  const [open, setOpen] = useState(false)
  const [seenFiles, setFiles] = useState(false)
  const [show, setShow] = useState('all')
  const short = path => (path === home || path.startsWith(`${home}/`) ? `~${path.slice(home.length)}` : path)
  const current = project?.path ?? draft?.project
  const add = path => change({ action: 'attach', path, mode: 'ro', exact: true })
  const pick = async () => {
    setChoosing(true)
    const chosen = (await choose())?.chosen ?? []
    setChoosing(false)
    const listed = chosen.filter(c => c.path === current || files.some(f => f.path === c.path)), fresh = chosen.filter(c => !listed.includes(c))
    if (listed.length) host.notify({ kind: 'info', message: `${T('Уже в списке', 'Already in the list')}: ${listed.map(c => short(c.path)).join(', ')}` })
    const risky = c => c.secret || c.link || c.writable
    setAsking(fresh.filter(risky))
    for (const c of fresh.filter(c => !risky(c))) await add(c.path)
  }
  const picked = asking[0]
  const next = () => setAsking(asking.slice(1))
  const shared = common.files.filter(f => f.on || f.own).length
  const without = (project || draft) && !current
  const toggle = path => on => change({ action: 'common_here', path, on })
  const own = path => small(T('Только этому чату', 'This chat only'), () => change({ action: 'demote', path }), 'text', T(`Оставить ${path} только этому чату`, `Keep ${path} for this chat only`))
  return jsxs(Section, {
    title: T('Папки и файлы', 'Folders and files'), hint: T('Из ваших файлов командам видно только то, что открыто здесь и всем чатам. Если агенту понадобится что-то ещё, Hermes спросит или, с галочкой, сразу откажет. Файл, приложенный к сообщению, открывается сам, только для чтения.', 'Of your files, commands see only what is open here and to all chats. If the agent needs anything else, Hermes asks or, with the checkbox, refuses at once. A file attached to a message opens by itself, for reading only.'),
    children: [
      jsxs('label', { className: 'flex items-start gap-2 text-sm cursor-pointer', title: T('Доступ ко всему, что не открыто, закрывается сразу, без окна. Это относится и к записи туда, где открыто только чтение. Отказы видны в «Недавних отказах», открыть можно оттуда или здесь.', 'Anything not open is refused at once, with no window. So is writing where only reading is open. Refusals are listed under “Recent refusals”; open what you need there or here.'), children: [
        jsx('input', { type: 'checkbox', className: 'mt-0.5 accent-(--ui-accent)', checked: Boolean(data.refuse_files), onChange: () => change({ action: 'refuse_files', value: !data.refuse_files }) }),
        T('Отказывать в доступе к закрытым файлам без вопроса', 'Refuse closed files without asking')] }),
      without
        ? jsx(Folder, { path: T('Без папки проекта', 'No project folder') })
        : jsx(Folder, { path: current ? short(current) : T('Папка проекта', 'Project folder'), note: T('Папка проекта', 'Project folder'), links: data.project?.links, mode: data.project_mode, onMode: next => change({ action: 'project_mode', mode: next }), real: current, reveal }),
      ...files.map(f => jsx(Folder, {
        path: short(f.path), mode: f.mode, links: f.links, onMode: next => change({ action: 'attach', path: f.path, mode: next, keep: true }), real: f.path, reveal,
        note: !f.usable ? GONE() : f.until ? `${T('Открыта', 'Open')} ${till(f.until)}` : f.common ? T(`Только этому чату. Для всех чатов: ${modeName(f.common)}`, `This chat only. For all chats: ${modeName(f.common)}`) : T('Только этому чату', 'This chat only'),
        children: [f.usable && !f.until && small(T('Всем чатам', 'All chats'), () => change({ action: 'promote', id: f.id }), 'text', T(`Открыть ${f.path} всем чатам`, `Open ${f.path} to all chats`)), small(T('Убрать', 'Remove'), () => change({ action: 'revoke', id: f.id }), 'text', `${T('Убрать', 'Remove')} ${f.path}`)]
      }, `own:${f.path}`)),
      ...siblings.map(path => jsx(Row, { title: short(path), note: T('Есть в этом проекте Hermes, но закрыта', 'In this Hermes project, but closed'), children: small(T('Открыть', 'Open'), () => change({ action: 'attach', path, mode: 'ro', exact: true }), 'secondary', `${T('Открыть', 'Open')} ${path}`) }, path)),
      picked
        ? div('flex flex-col gap-1.5 rounded bg-(--ui-bg-tertiary) p-2',
            jsx('div', { className: 'text-xs break-all', children: short(picked.path) }),
            div(muted, picked.folder ? T('вся папка', 'the whole folder') : T('только этот файл', 'this file only')),
            picked.secret && jsx('div', { className: 'text-xs font-medium', children: CAREFUL() }),
            picked.link && jsx('div', { className: 'text-xs font-medium', children: T(`Вы выбрали ссылку ${short(picked.link)}. Она ведёт сюда.`, `You chose the link ${short(picked.link)}. It leads here.`) }),
            picked.writable && jsx('div', { className: 'text-xs font-medium', children: T('Сейчас чат может сюда писать. С новым правилом сможет только читать.', 'The chat can write here now. With the new rule it can only read.') }),
            div('flex flex-wrap gap-1.5', small(T('Открыть на чтение', 'Open for reading'), async () => (await add(picked.path)) && next(), 'default'), small(T('Отмена', 'Cancel'), next, 'text'), asking.length > 1 && div(muted, `${T('Ещё', 'More')}: ${asking.length - 1}`)))
        : div('flex flex-wrap gap-1.5', small(T('Добавить…', 'Add…'), () => !choosing && pick()), small(`${T('Для всех чатов', 'For all chats')} (${shared < common.files.length ? `${shared} ${T('из', 'of')} ` : ''}${common.files.length})`, () => setOpen(true)),
            data.opened && small(`${T('Открытые файлы', 'Opened files')}: ${tally(data.opened, data.over?.opened)}`, () => setFiles(true))),
      data.opened && jsx(Window, {
        open: seenFiles, onClose: () => setFiles(false), title: T('Файлы, которые открывал этот чат', 'Files this chat opened'),
        hint: T('Через файловые инструменты Hermes: чтение, поиск, запись и правка. Файлы, которые изменили команды терминала, находятся после команды в папках с записью. Щелчок по файлу копирует полный путь, правая кнопка — показать в Finder. Что читали команды в терминале (cat, grep), сюда не попадает: песочница этого не сообщает.',
          'Through Hermes’ file tools: read, search, write and edit. Files changed by terminal commands are found after the command in the folders open for writing. Click a file to copy its full path; right-click to show it in Finder. What terminal commands read (cat, grep) is not listed: the sandbox does not report it.'),
        children: div('flex min-w-0 flex-col gap-2',
          data.opened.length > 0 && jsx(SegmentedControl, { options: OPENED_SHOW(), value: show, onChange: setShow, sizing: 'content' }),
          data.opened.length ? null : div(muted, T('Пока ничего.', 'Nothing yet.')),
          data.opened.length > 0 && show === 'made' && !data.opened.some(f => MADE.has(f.reason)) && div(muted, T('Этот чат пока ничего не создал и не изменил.', 'This chat has not made or changed anything yet.')),
          ...data.opened.filter(f => show === 'all' || MADE.has(f.reason)).map(f => jsx(PathMenu, { key: f.target, path: f.target, reveal, children: jsx(Row, { title: short(f.target), copyText: f.target, note: `${TOOL_DID()[f.reason] ?? f.reason} · ${ago(f.at)}${f.count > 1 ? ` · ×${f.count}` : ''}` }) })),
          data.opened.length > 0 && jsx('div', { children: small(T('Очистить список', 'Clear the list'), () => change({ action: 'clear_opened' }), 'text') }))
      }),
      jsxs(Window, {
        open, onClose: () => setOpen(false), title: T('Папки и файлы, открытые всем чатам', 'Folders and files open to all chats'),
        hint: T('Галочка действует только в этом чате: снимите её, и правило здесь отключится, а в других чатах останется.', 'The checkbox applies to this chat only: clear it and the rule is off here but stays in other chats.'),
        children: [
          ...common.files.map(f => jsx(Folder, {
            path: short(f.path), real: f.path, reveal, on: f.on, locked: f.own, onToggle: toggle(f.path), mode: f.mode, links: f.links, onMode: next => change({ action: 'common_folder', path: f.path, mode: next, keep: true }),
            note: !f.usable ? GONE() : f.own ? T('В этом чате для неё своё правило, действует оно', 'This chat has its own rule for it, and that one applies') : null,
            children: [own(f.path), small(T('Убрать у всех', 'Remove for all'), () => change({ action: 'common_folder', path: f.path, mode: 'none' }), 'text', T(`Убрать ${f.path} у всех чатов`, `Remove ${f.path} from all chats`))]
          }, f.path)),
          !common.files.length && div(muted, T('Своих папок и файлов здесь пока нет. Добавить: «Добавить…» в панели, затем «Все чаты».', 'No folders or files of your own here yet. To add one: “Add…” in the pane, then “All chats”.')),
          jsx('h3', { className: 'pt-2 text-sm font-medium', children: T('Стандартные, только чтение', 'Standard, read only') }),
          ...common.system.map(f => jsx(Folder, { path: f.path, real: f.path, reveal, on: f.on, onToggle: toggle(f.path), note: SYSTEM_NOTES()[f.path] }, f.path)),
          jsx(Folder, { path: common.macos.join(', '), on: true, locked: true, note: T('Сама macOS и компиляторы Apple. Отключить нельзя: без них команды и git не работают', 'macOS itself and Apple’s compilers. Cannot be turned off: commands and git need them') })
        ]
      })
    ]
  })
}

function Denials({ denials, net, change }) {
  if (!denials.length) return null
  const action = d => {
    if (d.kind === 'file') return small(T('Открыть чтение', 'Allow reading'), () => change({ action: 'attach', path: d.target, mode: 'ro' }), 'secondary', T(`Открыть на чтение ${d.target}`, `Allow reading ${d.target}`))
    if (net.mode === 'blacklist' || net.deny.some(s => s.host === d.target)) return null // refused by a rule someone set; undo it in the list
    return small(net.mode === 'off' ? T('Открыть только это', 'Open just this') : T('Разрешить', 'Allow'), () => change({ action: 'open_site', host: d.target }), 'secondary', `${T('Разрешить', 'Allow')} ${d.target}`)
  }
  return jsxs(Section, {
    title: T('Недавние отказы', 'Recent refusals'), hint: T('Куда чат пытался обратиться. Разрешайте, только если знаете зачем.', 'Where the chat tried to go. Allow only if you know why.'),
    children: [
      ...denials.slice(0, 10).map(d => jsx(Row, {
        title: d.target, copyText: d.target, note: `${d.reason === 'port' ? T('порт этого компьютера', 'port of this computer') : d.kind === 'net' ? T('сайт', 'site') : d.reason === 'write' ? T('запись в файл', 'file write') : T('файл', 'file')} · ${ago(d.at)}${d.count > 1 ? ` · ×${d.count}` : ''}`,
        children: d.reason === 'write' ? null : action(d)
      }, `${d.kind}:${d.target}`)),
      jsx('div', { children: small(T('Очистить список', 'Clear the list'), () => change({ action: 'clear_denials' }), 'text') })
    ]
  })
}

const KINDS = () => ({ background: T('в фоне', 'in the background'), command: T('выполняется сейчас', 'running now'), python: T('хранит переменные между вызовами', 'keeps variables between calls'), service: T('служебная команда Hermes', 'Hermes housekeeping') })
const JOB_NAMES = () => ({ python: T('Python чата (execute_code)', 'The chat’s Python (execute_code)'), service: T('Работа с файлами или скриптом', 'File or script work') })

const ENDED = code => (code === 'background' ? T('запущена в фоне', 'started in the background') : code === 'None' ? T('прервана, кода нет', 'interrupted, no code')
  : `${code === '0' ? T('выполнена', 'done') : T('ошибка', 'failed')}, ${T('код', 'code')} ${code}`)


// A server's port and how long it stays open; when it closes, the plugin stops the server.
const portNote = p => `${T('порт', 'port')} ${p.port} ${p.until ? till(p.until) : T('для этого чата', 'for this chat')}`

// A command of the history. A long one shows four lines and an arrow that opens the rest; the list carries only its beginning.
function Command({ command: c, whole, show }) {
  const [open, setOpen] = useState(false)
  const [full, setFull] = useState(null)
  const [long, setLong] = useState(false)
  const box = useRef(null)
  useEffect(() => {
    const look = () => box.current && !open && setLong(box.current.scrollHeight > box.current.clientHeight + 1)
    look()
    if (!globalThis.ResizeObserver || !box.current) return
    const seen = new ResizeObserver(look)
    seen.observe(box.current)
    return () => seen.disconnect()
  }, [open])
  const text = async () => {
    if (!c.cut || full !== null) return full ?? c.target
    const got = await whole(c.id)
    if (got !== null) setFull(got)
    return got
  }
  const toggle = async () => {
    if (!open && (await text()) === null) return
    setOpen(!open)
    if (open) setTimeout(() => box.current?.scrollIntoView({ block: 'nearest' }), 0) // closed from the middle of a long script
  }
  const take = async () => { const all = await text(); if (all !== null) copy(all) }
  const label = open ? T('Свернуть', 'Collapse') : T('Показать целиком', 'Show in full')
  return div('flex min-w-0 items-start gap-1',
    div('min-w-0 flex-1',
      jsx('button', { type: 'button', onClick: take, title: T('Скопировать', 'Copy'), 'aria-label': `${T('Скопировать', 'Copy')}: ${c.target}`,
        className: 'w-full cursor-pointer rounded text-left hover:bg-(--chrome-action-hover)',
        children: jsx('div', { ref: box, className: `${open ? '' : 'line-clamp-4 '}font-mono text-xs break-all whitespace-pre-wrap`, children: open ? full ?? c.target : c.target }) }),
      div(muted, `${c.ended === undefined ? ENDED(c.reason) : `${T('в фоне', 'in the background')}: ${c.ended ? ENDED(c.ended) : T('остановлена', 'stopped')}`} · ${ago(c.at)}${c.count > 1 ? ` · ×${c.count}` : ''}`)),
    // The arrow stays in sight, below the window's cross, while a long script scrolls; its place is kept in every row, so the text does not jump.
    jsxs('div', { className: 'flex shrink-0 justify-end', style: { width: '3rem', position: 'sticky', top: '2rem' }, children: [
      c.output && jsx(Button, { size: 'xs', variant: 'text', onClick: show, title: T('Показать вывод', 'Show the output'), 'aria-label': `${T('Показать вывод', 'Show the output')}: ${c.target}`, children: jsx(Codicon, { name: 'output', size: '0.875rem' }) }),
      jsx('div', { style: { width: '1.5rem' }, children: (open || long || c.cut) && jsx(Button, { size: 'xs', variant: 'text', onClick: toggle, title: label, 'aria-label': label, 'aria-expanded': open, children: jsx(Codicon, { name: open ? 'chevron-up' : 'chevron-down', size: '0.875rem' }) }) })] }))
}

// What a process prints, asked for every second while the window is open. The text stays when the process has ended.
function Output({ job, running, printed, onClose }) {
  const [text, setText] = useState(null)
  const [failed, setFailed] = useState('')
  const [code, setCode] = useState(null)
  const box = useRef(null)
  const follow = useRef(true) // until the user scrolls up
  const mark = useRef()
  useEffect(() => {
    let timer, closed = false
    const look = async () => {
      try {
        const got = await printed(job.run, mark.current)
        if (closed) return
        setFailed(got.known ? '' : T('он уже не хранится', 'it is no longer kept'))
        setCode(got.exit ?? null)
        if (got.text !== undefined) { mark.current = got.mark; setText(got.text) }
      } catch (e) {
        if (closed) return
        setFailed(reason(e))
      }
      if (running) timer = setTimeout(look, 1000) // after the answer, so slow ones do not pile up
    }
    void look() // once more when it has ended: its last lines
    return () => { closed = true; clearTimeout(timer) }
  }, [job.run, running])
  useEffect(() => { if (follow.current && box.current) box.current.scrollTop = box.current.scrollHeight }, [text])
  const onScroll = ({ currentTarget: el }) => { follow.current = el.scrollHeight - el.scrollTop - el.clientHeight < 24 }
  return jsx(Window, {
    open: true, onClose, title: T('Вывод процесса', 'Process output'), style: { width: 'min(92vw, 56rem)', maxWidth: 'none' },
    hint: T('stdout и stderr вместе, обновляется раз в секунду. У длинного вывода показана только часть. Некоторые программы печатают порциями, их строки появятся с задержкой.',
      'stdout and stderr together, updated every second. Of a long output only a part is shown. Some programs print in portions, so their lines come late.'),
    children: div('flex min-w-0 flex-col gap-2',
      jsx('div', { className: 'line-clamp-2 font-mono text-xs break-all', title: job.command, children: job.command }),
      jsx('pre', {
        ref: box, onScroll, tabIndex: 0, 'aria-label': T('Вывод процесса', 'Process output'), style: { height: '50vh' },
        className: 'overflow-y-auto rounded border border-(--ui-stroke-secondary) p-2 font-mono text-xs break-words whitespace-pre-wrap',
        children: text || jsx('span', { className: muted, children: text === null ? '' : T('Пока ничего не напечатано.', 'Nothing printed yet.') })
      }),
      div('flex items-center justify-between gap-2',
        div(muted, failed ? `${T('Вывод не прочитан', 'The output was not read')}: ${failed}` : running ? `${T('Работает', 'Running')} · ${lasts(job.at)}` : code === null ? T('Процесс завершён', 'The process has ended') : `${T('Завершён', 'Ended')}: ${ENDED(code)}`),
        small(T('Скопировать всё', 'Copy all'), () => copy(text ?? ''), 'text')))
  })
}

function Jobs({ jobs, commands, over, limit, change, reload, whole, printed }) {
  const [open, setOpen] = useState(false)
  const [shown, setShown] = useState(null) // the job whose output is open: kept here, since its row goes when it ends
  const stop = async id => {
    if (await change({ action: 'stop', ...(id === undefined ? {} : { id }) })) setTimeout(reload, 400) // the killed ones take a moment to go
  }
  return jsxs(Section, {
    title: T('Процессы чата', 'Chat processes'), hint: T('Щелчок по процессу показывает его вывод. Запущенный процесс сохраняет доступ к файлам, с которым начал, даже если вы его отозвали. Сервер останавливается, когда закрывается его порт.', 'Click a process to see what it prints. A running process keeps the file access it started with, even if you revoked it. A server stops when its port closes.'),
    children: [
      jobs.length ? null : div(muted, T('Сейчас ничего не запущено.', 'Nothing is running now.')),
      ...jobs.map(j => jsx(Row, {
        title: j.command || JOB_NAMES()[j.kind], note: [`${KINDS()[j.kind]} · ${lasts(j.at)}`, ...(j.ports ?? []).map(portNote)].join(' · '),
        ...(j.output ? { onOpen: () => setShown(j), openLabel: T('Показать вывод', 'Show the output') } : {}),
        children: jsx(Tip, { label: T('Завершить', 'Stop'), children: jsx(Button, { size: 'xs', variant: 'text', onClick: () => stop(j.id), 'aria-label': `${T('Завершить', 'Stop')}: ${j.command || JOB_NAMES()[j.kind]}`, children: jsx(Codicon, { name: 'close', size: '0.875rem' }) }) })
      }, j.id)),
      div('flex flex-wrap gap-1.5', jobs.length > 1 && small(T('Завершить все', 'Stop all'), () => stop()), commands && small(`${T('История команд', 'Command history')}: ${tally(commands, over)}`, () => setOpen(true))),
      commands && jsx(Window, {
        open, onClose: () => setOpen(false), title: T('Команды этого чата', 'Commands of this chat'),
        style: shown ? { opacity: 0 } : undefined, // windows are translucent: the list would show through the output; it keeps its scroll
        hint: T(`Что агент выполнял в терминале, последние ${limit}. Щелчок по команде копирует её целиком, стрелка раскрывает длинную, значок рядом показывает вывод, если он ещё хранится. Повторы собраны в одну строку. Код execute_code сюда не попадает.`,
          `What the agent ran in the terminal, the last ${limit}. Click a command to copy all of it; the arrow opens a long one, the icon beside it shows the output while it is kept. Repeats are folded into one row. execute_code is not listed.`),
        children: div('flex min-w-0 flex-col gap-2',
          commands.length ? null : div(muted, T('Пока ничего.', 'Nothing yet.')),
          ...commands.map(c => jsx(Command, { command: c, whole, show: () => setShown({ run: c.run, command: c.target, at: c.at }) }, c.id)),
          commands.length > 0 && jsx('div', { children: small(T('Очистить список', 'Clear the list'), () => change({ action: 'clear_commands' }), 'text') }))
      }),
      shown && jsx(Output, { job: shown, running: jobs.some(j => j.run === shown.run), printed, onClose: () => setShown(null) }, `output:${shown.run}`) // above the history
    ]
  })
}

// --- questions: the Python half waits for the answer; closing the window or saying nothing means no ---
const $questions = atom([])
const $hosts = atom([]) // places where the window can appear; the first mounted one shows it
let questionId = 0

const answerQuestion = (id, value) => {
  $questions.get().find(q => q.id === id)?.resolve(value)
  $questions.set($questions.get().filter(q => q.id !== id))
}

const askHere = payload => new Promise(resolve => {
  const id = ++questionId
  $questions.set([...$questions.get(), { id, resolve, ...payload }])
})

const onQuestion = request => {
  if (!request.windowServesProfile || !$hosts.get().length) return request.decline()
  return new Promise(resolve => {
    const id = ++questionId
    $questions.set([...$questions.get(), { id, resolve, ...request.payload, elsewhere: !request.windowShowsSession }])
    request.signal.addEventListener('abort', () => answerQuestion(id, { choice: 'none' }))
  })
}

const ABOUT = {
  mac: q => [T(`Открыть чату «${MAC()[q.target][0]}»?`, `Open “${MAC()[q.target][0]}” to the chat?`), `${MAC()[q.target][1]}. ${T('Команда обратилась к этому, возможно, лишь попутно. Вопрос задаётся один раз на чат. Режим для всех чатов — в настройках плагина.', 'A command reached for this, maybe only in passing. This is asked once in a chat. The mode for all chats is in the plugin settings.')}`],
  site: q => [T(`Открыть сайт ${q.target}?`, `Open the site ${q.target}?`), T('Команда агента хочет к нему подключиться. Через открытый сайт можно не только скачивать, но и отправлять данные из проекта.', 'A command of the agent wants to connect to it. An open site can be used not only to download but also to send data out of the project.')],
  page: q => [T(`Открыть сайт ${q.target}?`, `Open the site ${q.target}?`), T('Страницу читает сам Hermes, а не команда в песочнице. Вы разрешаете весь сайт, не только эту страницу, и командам тоже, а через них можно и отправлять данные.', 'Hermes itself reads the page, not a command in the sandbox. You allow the whole site, not just this page, and to commands too, which can also send data out.')],
  device: q => [T(`Открыть устройство ${q.target}?`, `Open the device ${q.target}?`), T('Это адрес вашей домашней сети: роутер, диск, принтер или другой компьютер.', 'This is an address in your home network: a router, a drive, a printer or another computer.')],
  port: q => [T(`Открыть порт ${q.target.split(':').pop()} на этом компьютере?`, `Open port ${q.target.split(':').pop()} on this computer?`),
    T(`Его слушает ${q.program ? `программа «${q.program}»` : 'неизвестная программа'}. Она работает вне песочницы, и агент сможет всё, что она умеет.`, `${q.program ? `The program “${q.program}”` : 'An unknown program'} listens on it. It runs outside the sandbox, and the agent will be able to do whatever it can.`)],
  listen: q => [T(`Разрешить сервер на порту ${q.target.split(':').pop()}?`, `Allow a server on port ${q.target.split(':').pop()}?`),
    T('Команда агента хочет запустить сервер, например для разработки сайта. К нему смогут подключаться только программы этого компьютера: сервер, доступный из сети, плагин остановит.', 'A command of the agent wants to run a server, for example to develop a site. Only programs on this computer will be able to connect to it: the plugin stops a server that the network can reach.')],
  attached: () => [T('Открыть чату прикреплённую папку?', 'Open the attached folder to the chat?'), T('Она лежит вне проекта. Без разрешения агент не сможет её прочитать.', 'It is outside the project. Without permission the agent cannot read it.')],
  files: q => [q.mode === 'rw' ? T('Разрешить менять файлы?', 'Allow changing files?') : T('Разрешить читать файлы?', 'Allow reading files?'), T('Агент обратился к файлам, которые этому чату не открыты.', 'The agent reached for files that are not open to this chat.')]
}

function Question({ question: q, more }) {
  const last = q.secret ? 0 : q.options?.length - 1 // beside keys, suggest the narrowest choice
  const [path, setPath] = useState(q.options?.[last]?.path)
  const [mode, setMode] = useState(q.mode)
  const [ready, setReady] = useState(false)
  useEffect(() => {
    // The window may appear under the user's hands: a key or click meant for something else must not answer it.
    const timer = setTimeout(() => setReady(true), 700)
    return () => clearTimeout(timer)
  }, [])
  const short = p => (q.home && p.startsWith(`${q.home}/`) ? `~${p.slice(q.home.length)}` : p)
  const reply = choice => ready && answerQuestion(q.id, { choice, ...(q.options ? { path, mode } : {}) })
  const [title, text] = ABOUT[q.kind](q)
  const button = (label, choice, variant = 'secondary') => jsx(Button, { size: 'sm', variant, disabled: !ready, onClick: () => reply(choice), children: label })
  return jsx(Dialog, { open: true, onOpenChange: open => open || answerQuestion(q.id, { choice: 'none' }), children: jsxs(DialogContent, { children: [
    jsxs(DialogHeader, { children: [jsx(DialogTitle, { className: q.kind === 'mac' ? '' : 'break-all', children: title }), jsx(DialogDescription, { children: text })] }),
    q.options && div('flex min-w-0 flex-col gap-2',
      ...q.options.map(o => jsxs('label', { className: 'flex cursor-pointer items-start gap-2 text-xs', children: [
        q.options.length > 1 && jsx('input', { type: 'radio', name: `srtbox-ask-${q.id}`, className: 'mt-0.5 accent-(--ui-accent)', checked: path === o.path, onChange: () => setPath(o.path) }),
        div('min-w-0', jsx('div', { className: 'break-all', children: short(o.path) }), div(muted, o.folder ? T('вся папка', 'the whole folder') : T('только этот файл', 'this file only')))
      ] }, o.path)),
      jsx(SegmentedControl, { options: MODE(), value: mode, onChange: setMode, sizing: 'content' })),
    div('flex flex-col gap-1',
      q.secret && jsx('div', { className: 'text-xs font-medium', children: CAREFUL() }),
      q.taint && jsx('div', { className: 'text-xs font-medium', children: T('В чате есть чужой текст: просьба может исходить от него, а не от вас.', 'The chat read web pages: the request may come from them, not from you.') }),
      q.detail && div(`${muted} break-all`, `${q.kind === 'mac' ? T('Команда', 'Command') : T('Адрес', 'Address')}: ${q.detail}`),
      q.project && div(`${muted} break-all`, `${q.elsewhere ? T('Другой чат, проект', 'Another chat, project') : T('Проект чата', 'Chat project')}: ${short(q.project)}`),
      (q.seconds || q.patient || more > 0) && div(muted, `${q.seconds ? T(`Без ответа через ${q.seconds} с будет отказ.`, `Without an answer it is refused in ${q.seconds} s.`) : q.patient ? T('Ждёт вашего ответа.', 'Waits for your answer.') : ''}${more ? T(` Ещё вопросов: ${more}.`, ` More questions: ${more}.`) : ''}`)),
    jsxs(DialogFooter, { className: 'flex-wrap', children: [button(q.kind === 'attached' ? T('Не открывать', 'Do not open') : T('Запретить', 'Deny'), 'deny', 'default'), q.kind !== 'mac' && button(T('На 10 минут', 'For 10 minutes'), 'temp'), button(q.kind === 'mac' ? T('Разрешить', 'Allow') : T('Этому чату', 'This chat'), 'chat'), !['listen', 'mac'].includes(q.kind) && button(T('Всем чатам', 'All chats'), 'all')] })
  ] }) })
}

function Questions({ place }) {
  useLang()
  const list = useValue($questions)
  const hosts = useValue($hosts)
  useEffect(() => {
    $hosts.set([...$hosts.get(), place])
    return () => $hosts.set($hosts.get().filter(p => p !== place))
  }, [place])
  return hosts[0] === place && list.length ? jsx(Question, { question: list[0], more: list.length - 1 }, list[0].id) : null
}

function Panel() {
  useLang()
  const sessionId = useValue(host.state.focusedSessionId)
  const storedId = useValue(host.state.focusedStoredSessionId)
  const cwd = useValue(host.state.cwd)
  const draft = !sessionId && !storedId
  const [name, setName] = useState(draftName)
  const [resetting, setResetting] = useState(false)
  useEffect(() => {
    if (!draft) return
    const look = () => setName(draftName()) // "New chat" pressed while a new chat is already open tells nobody
    look()
    const timer = setInterval(look, 400)
    return () => clearInterval(timer)
  }, [draft])
  const queryKey = draft ? [KEY, 'policy', 'draft', name] : [KEY, 'policy', sessionId]
  const where = { cwd, ...(draft ? { draft: name } : {}) }
  const { data, error, isLoading } = useQuery({
    queryKey, queryFn: () => call('get', sessionId, where), enabled: draft || Boolean(sessionId), refetchInterval: query => (query.state.data?.jobs?.length ? 4_000 : 15_000), retry: 1
  })
  useEffect(() => {
    if (draft) void queryClient.invalidateQueries({ queryKey: draftKey() }) // another folder was picked for the new chat
  }, [draft, cwd])
  useEffect(() => { if (data) force(data.language) }, [data?.language])
  const change = async params => {
    try {
      const next = await call('change', sessionId, { ...where, ...params })
      if (next && 'terminal' in next) queryClient.setQueryData(queryKey, next)
      return next ?? true
    } catch (e) {
      host.notify({ kind: 'error', title: T('Права не изменены', 'Rights not changed'), message: reason(e) })
      return null
    }
  }
  // The window belongs to the backend, which waits for the user up to ten minutes (srtbox/picker.py).
  const choose = async () => {
    try {
      return await call('pick', sessionId, where, 620_000)
    } catch (e) {
      host.notify({ kind: 'error', title: T('Окно выбора не открылось', 'The window did not open'), message: reason(e) })
    }
  }
  const whole = async id => { // the full text of a command in the history
    try {
      const { text } = await call('command', sessionId, { ...where, id })
      if (text !== null) return text
      host.notify({ kind: 'info', message: T('Этой команды уже нет в истории.', 'This command is no longer in the history.') })
    } catch (e) {
      host.notify({ kind: 'error', title: T('Команда не прочитана', 'The command was not read'), message: reason(e) })
    }
    return null
  }
  const printed = (run, seen) => call('output', sessionId, { ...where, run, seen }) // what a command printed so far
  const reveal = async path => {
    try {
      await call('reveal', sessionId, { ...where, path })
    } catch (e) {
      host.notify({ kind: 'error', title: T('Не открыто в Finder', 'Not shown in Finder'), message: reason(e) })
    }
  }
  if (!sessionId && !draft) return jsx(EmptyState, { title: T('Чат загружается', 'The chat is loading'), description: T('Права появятся, когда Hermes откроет этот чат.', 'The rights appear once Hermes opens this chat.') })
  if (!data) {
    return isLoading ? null : jsx(EmptyState, { title: T('Права недоступны', 'Rights unavailable'), description: `${T('Серверная часть плагина srtbox не ответила', 'The srtbox plugin’s server half did not answer')}: ${reason(error)}` })
  }
  return div('flex h-full min-w-0 flex-col overflow-x-hidden overflow-y-auto',
    !data.active && jsx(Section, { shown: true, title: T('Песочница выключена', 'The sandbox is off'), hint: T('Команды этого Hermes работают с полными правами, настройки ниже не действуют. Включить: terminal.backend: srtbox в config.yaml.', 'Commands of this Hermes run with full rights; the settings below do not apply. To turn it on: terminal.backend: srtbox in config.yaml.') }),
    data.error && jsx(Section, { shown: true, title: T('Ошибка в настройках плагина', 'Error in the plugin settings'), hint: `${T('Команды не выполняются', 'Commands do not run')}: ${data.error}` }),
    jsxs(Section, {
      title: draft ? T('Новый чат', 'New chat') : T('Этот чат', 'This chat'),
      hint: draft ? T('Эти права получит чат, который вы начнёте следующим сообщением. Кнопка «Новый чат» вернёт обычные.', 'The chat you start with your next message gets these rights. The “New chat” button brings back the usual ones.') : T('Права ниже действуют только в нём, если не сказано иное.', 'The rights below apply to this chat only, unless stated otherwise.'),
      children: [
        div('flex flex-wrap gap-1.5', small(T('Сбросить настройки', 'Reset settings'), () => (draft ? change({ action: 'reset' }) : setResetting(true))),
          data.instructions !== undefined && jsx(Instructions, { saved: data.instructions, change }),
          small(T('Настройки плагина…', 'Plugin settings…'), openSettings, 'text', T('Открыть настройки srtbox: правила для всех чатов, списки инструментов', 'Open the srtbox settings: rules for all chats, tool lists'))),
        jsxs('label', { className: 'flex items-start gap-2 text-sm cursor-pointer', title: data.patient ? T('Вопросы песочницы о сайтах, портах и папках не закрываются сами. Команда терминала всё равно ждёт не дольше своего предела в Hermes.', 'The sandbox\'s questions about sites, ports and folders do not close by themselves. A terminal command still waits no longer than its limit in Hermes.')
              : T(`Без ответа вопрос закроется отказом через ${data.ask_seconds ?? 60} с.`, `Without an answer a question closes as a refusal in ${data.ask_seconds ?? 60} s.`), children: [
          jsx('input', { type: 'checkbox', className: 'mt-0.5 accent-(--ui-accent)', checked: Boolean(data.patient), onChange: () => change({ action: 'patient', value: !data.patient }) }),
          T('Ждать моего ответа без ограничения', 'Wait for my answer as long as it takes')] }),
        jsx(Mark, { taint: data.taint, change }),
        jsx(ConfirmDialog, {
          open: resetting, onClose: () => setResetting(false), title: T('Сбросить настройки этого чата?', 'Reset the settings of this chat?'),
          description: T('Его папки, сайты и переключатели станут такими, как у всех чатов. Сами файлы не изменятся.', 'Its folders, sites and switches become those of all chats. The files themselves do not change.'),
          confirmLabel: T('Сбросить', 'Reset'), cancelLabel: T('Отмена', 'Cancel'), destructive: true, dismissOnConfirm: true, onConfirm: () => change({ action: 'reset' })
        })
      ]
    }),
    jsx(Terminal, { state: data.terminal, taint: data.taint, quiet: data.quiet, change }),
    jsx(SwitchRow, {
      name: 'host', title: T('Вне песочницы', 'Outside the sandbox'),
      hint: T('Браузер, предпросмотр страниц и управление компьютером работают с вашими правами: сеть и папки ниже их не ограничивают. В окне вопроса можно разрешить один раз или до конца чата; любое переключение здесь отменяет такое разрешение.',
        'The browser, page previews and computer control run with your rights: the network and folders below do not limit them. The question window allows once or for the rest of the chat; any move of this switch cancels such a permission.'), state: data.host, change,
      confirmOn: { title: T('Разрешить работу вне песочницы?', 'Allow work outside the sandbox?'), text: T('Модель сможет запускать код с вашими правами и читать любые ваши файлы, не спрашивая. Так будет, пока вы не вернёте переключатель.', 'The model will be able to run code with your rights and read any of your files without asking, until you move the switch back.') }
    }),
    data.mcp?.length > 0 && jsx(McpServers, { servers: data.mcp, taint: data.taint, quiet: data.quiet_mcp, change }),
    data.net && jsx(Network, { net: data.net, serve: data.serve ?? [], common: data.common, trusted: data.trusted, off: data.sites_off, visits: data.visits, over: data.over?.visits, change }),
    data.net && data.search && jsx(Search, { state: data.search, net: data.net, searches: data.searches, over: data.over?.searches, limit: data.limit ?? 100, change }),
    data.files && jsx(Files, { data, change, choose, reveal }, `files:${sessionId ?? storedId ?? name}`),
    data.net && jsx(Denials, { denials: data.denials, net: data.net, change }),
    !draft && jsx(Jobs, { jobs: data.jobs ?? [], commands: data.commands, over: data.over?.commands, limit: data.limit ?? 100, change, whole, printed, reload: () => queryClient.invalidateQueries({ queryKey }) }))
}

// --- marks in the chat list: one request for all visible rows ---
const $badges = atom({})

function makeBadges(ctx) {
  const seen = new Set()
  let cancel = null
  const load = async () => {
    cancel = null
    if (!seen.size) return
    try {
      const got = await call('badges', null, { ids: [...seen].slice(-300) })
      force(got.language)
      $badges.set(got.badges ?? {})
    } catch {
      $badges.set({}) // an unknown state must not look like a known one
    }
  }
  const refresh = () => { cancel ??= ctx.setTimeout(load, 200) }
  return { refresh, see: id => { if (!seen.has(id)) { seen.add(id); refresh() } } }
}

const MARKS = () => [
  [b => b.taint && b.quiet, 'warning', T('В чате чужой текст, вопросы о командах отключены', 'The chat holds text of others, questions about commands are off')],
  [b => b.taint && !b.quiet, 'warning', T('В чате чужой текст: команды требуют подтверждения', 'The chat holds text of others: commands need confirmation')],
  [b => b.host === 'on', 'unlock', T('Вне песочницы разрешено без вопросов', 'Outside the sandbox allowed without asking')],
  [b => b.terminal === 'off', 'circle-slash', T('Терминал выключен', 'Terminal off')],
  [b => b.terminal === 'approve', 'question', T('Терминал с подтверждением', 'Terminal asks for confirmation')],
  [b => b.net === 'all' || b.net === 'blacklist', 'globe', T('Сеть открыта', 'Network open')],
  [b => b.net === 'whitelist', 'shield', T('Сеть только для разрешённых сайтов', 'Network for allowed sites only')]
]

function Badge({ sessionId, see }) {
  useLang()
  const badge = useValue($badges)[sessionId]
  useEffect(() => see(sessionId), [sessionId])
  const marks = badge ? MARKS().filter(([test]) => test(badge)) : []
  if (!marks.length) return null
  return jsx('span', { className: 'inline-flex items-center gap-1 text-(--ui-text-tertiary)', children: marks.map(([, icon, label]) =>
    jsx(Tip, { label, children: jsx('span', { role: 'img', 'aria-label': label, className: 'inline-flex', children: jsx(Codicon, { name: icon, size: '0.75rem' }) }) }, icon)) })
}

const PANE = `${KEY}:policy`
const showPane = () => host.revealPane?.(PANE)
// The status-bar button only shows the pane. Hiding is not offered: Hermes' right-side toggle counts only its own tool
// panes (redesign/developer-tool-panel.ts shownTools), so with this pane in front it opens Overview instead of folding.
// The form Hermes draws from config_schema in plugin.yaml (Settings → Plugins → srtbox).
const openSettings = () => host.navigate(`/settings?tab=plugins&agent=${KEY}`)

export default {
  id: 'srtbox',
  name: 'srtbox: chat rights',
  register(ctx) {
    const badges = makeBadges(ctx)
    // One key is enough: its value says which language Hermes resolved for this plugin.
    ctx.i18n?.register?.({ en: { lang: 'en' }, ru: { lang: 'ru' } })
    const t = ctx.i18n?.t
    if (typeof t === 'function' && (t('lang') === 'ru' || t('lang') === 'en')) LANG = HERMES = t('lang')
    ctx.register({ id: 'policy', area: 'panes', title: T('Права', 'Rights'), data: { placement: 'right', width: '320px', uncloseable: true /* Hermes switches a plugin off with its only pane */ }, render: () => jsx(Panel, {}) })
    ctx.register({ id: 'marks', area: SESSION_ROW_AREAS.trailing, data: { render: ({ sessionId }) => jsx(Badge, { sessionId, see: badges.see }) } })
    ctx.register({ id: 'new-chat', area: COMPOSER_AREAS.middleware, data: { handler: beforeSend } })
    // The status bar can be hidden by the user and the composer is absent on some pages, so either may carry the window.
    ctx.register({ id: 'ask-bar', area: STATUSBAR_AREAS.right, render: () => jsxs('span', { className: 'inline-flex items-center', children: [jsx(Questions, { place: 'bar' }), jsx(Tip, { label: T('Права чата', 'Chat rights'), children: jsx(Button, { size: 'xs', variant: 'text', onClick: showPane, 'aria-label': T('Показать вкладку «Права»', 'Show the Rights tab'), children: T('Права', 'Rights') }) })] }) })
    ctx.register({ id: 'show', area: PALETTE_AREA, data: { id: 'srtbox.show', label: T('Показать права чата', 'Show chat rights'), keywords: ['srtbox', 'sandbox', 'rights', 'права'], run: showPane } })
    ctx.register({ id: 'settings', area: PALETTE_AREA, data: { id: 'srtbox.settings', label: T('Настройки песочницы (srtbox)', 'Sandbox settings (srtbox)'), keywords: ['srtbox', 'sandbox', 'settings', 'песочница', 'права', 'настройки'], run: openSettings } })
    ctx.register({ id: 'ask-composer', area: COMPOSER_AREAS.top, render: () => jsx(Questions, { place: 'composer' }) })
    ctx.onRequest('ask', onQuestion)
    const reread = () => {
      void queryClient.invalidateQueries({ queryKey: [KEY] })
      badges.refresh()
    }
    ctx.onEvent('plugin.srtbox.policy.changed', reread)
    // Sent by Hermes itself when its settings form saves ours (tui_gateway plugins.settings): language, lists.
    ctx.onEvent('plugin.srtbox.settings.changed', reread)
    ctx.setInterval(badges.refresh, 60_000)
    ctx.onDispose(() => {
      $badges.set({})
      $questions.get().forEach(q => answerQuestion(q.id, { choice: 'none' }))
    })
  }
}
