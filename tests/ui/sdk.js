export { Button } from '@/components/ui/button'
export { Codicon } from '@/components/ui/codicon'
export { ConfirmDialog } from '@/components/ui/confirm-dialog'
export { ContextMenu, ContextMenuContent, ContextMenuItem, ContextMenuSeparator, ContextMenuTrigger } from '@/components/ui/context-menu'
export { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
export { EmptyState } from '@/components/ui/empty-state'
export { Input } from '@/components/ui/input'
export { ScrollArea } from '@/components/ui/scroll-area'
export { SegmentedControl } from '@/components/ui/segmented-control'
export { Tip } from '@/components/ui/tooltip'
export { Textarea } from '@/components/ui/textarea'
// ?lang=en shows the pane as Hermes in English would; the default here is Russian.
export const usePluginI18n = () => key => (key === 'lang' ? new URLSearchParams(location.search).get('lang') || 'ru' : key)
export { SESSION_ROW_AREAS } from '@/lib/session-row-slots'
export const COMPOSER_AREAS = { middleware: 'composer.middleware', top: 'composer.top' }
export const PALETTE_AREA = 'palette'
export const STATUSBAR_AREAS = { left: 'statusBar.left', right: 'statusBar.right' }
export { useStore as useValue } from '@nanostores/react'
export { useQuery } from '@tanstack/react-query'
import { QueryClient } from '@tanstack/react-query'
import { atom } from 'nanostores'
export { atom }
export const queryClient = new QueryClient()
const now = () => Math.floor(Date.now() / 1000)
const SCRIPT = `python3 - <<'EOF'\nimport json\n${Array.from({ length: 40 }, (_, i) => `print('step ${i + 1}', json.dumps({'day': ${i + 1}}))`).join('\n')}\nEOF`
const S = window.S = { printed: { 11: '> weather-app@1.0.0 build\n> vite build\n\ntransforming...\n', 12: '', b1: 'src/api.ts(4,7): error TS2322\n', d1: 'port 5173 is in use\n' }, exits: { b1: '2', d1: '1' }, instructions: 'Answer briefly.', patient: false, quiet: false, quiet_mcp: false, refuse_files: false, ask_seconds: 60, limit: 100, over: {}, language: new URLSearchParams(location.search).get('force') || 'auto', jobs: [{ id: 11, run: '11', kind: 'command', command: 'npm run build', at: now() - 5, output: true }, { id: 12, run: '12', kind: 'background', command: 'cd /Users/me/src/weather-app && npm run dev -- --port 5173', at: now() - 900, output: true, ports: [{ port: 5173, until: now() + 420 }] }, { id: 13, kind: 'python', command: '', at: now() - 9000 }], project_mode: 'rw', serve: [{ port: 5173, until: now() + 420 }, { port: 8001 }], active: true, taint: { tool: 'terminal → wttr.in', at: now() - 300 }, terminal: { value: 'on', own: false }, search: { value: 'on', own: false }, host: { value: 'approve', own: false },
  mcp: [{ name: 'notes', id: 'a', where: '/Users/me/.local/bin/notes-mcp', live: true, value: 'on', common: 'on', safe: true }, { name: 'docs-search', id: 'b', where: 'http://127.0.0.1:8080/mcp/message', live: false, value: 'approve', common: 'approve' }],
  trusted: { own: ['pypi.org'], common: ['registry.npmjs.org'] },
  commands: [{ kind: 'command', id: 'long', cut: true, target: SCRIPT.slice(0, 500), reason: '0', count: 1, at: now() - 10 }, { kind: 'command', id: 'build', target: 'npm run build', reason: '2', run: 'b1', output: true, count: 3, at: now() - 30 }, { kind: 'command', id: 'status', target: 'git status', reason: '0', count: 1, at: now() - 200 }, { kind: 'command', id: 'dev', target: "npm run dev -- --port 5173 > /tmp/dev.log", reason: 'background', run: 'd1', output: true, ended: '1', count: 1, at: now() - 900 }],
  searches: [{ kind: 'search', target: 'open-meteo API free forecast JSON example', reason: 'web_search', count: 1, at: now() - 150, more: { found: 3, links: [{ title: 'Weather Forecast API | Open-Meteo.com', url: 'https://open-meteo.com/en/docs' }, { title: 'open-meteo/open-meteo: Free Weather Forecast API', url: 'https://github.com/open-meteo/open-meteo' }, { title: '', url: 'https://example.org/weather' }] } }, { kind: 'search', target: 'vite proxy websocket 5173', reason: 'web_search', count: 2, at: now() - 1100, more: { error: 'HTTP 429' } }, { kind: 'search', target: 'weather-app qzx', reason: 'web_search', count: 1, at: now() - 1500, more: { found: 0, links: [] } }],
  opened: [{ kind: 'file', target: '/Users/me/src/weather-app/dist/index.html', reason: 'terminal', count: 1, at: now() - 30 }, { kind: 'file', target: '/Users/me/src/weather-app/src/api.ts', reason: 'patch', count: 4, at: now() - 60 }, { kind: 'file', target: '/Users/me/src/weather-app/README.md', reason: 'read_file', count: 1, at: now() - 700 }, { kind: 'file', target: '/Users/me/src/weather-app', reason: 'search_files', count: 2, at: now() - 900 }],
  visits: [{ kind: 'net', target: 'wttr.in', reason: 'terminal', count: 3, at: now() - 120, trusted: false }, { kind: 'net', target: 'pypi.org', reason: 'terminal', count: 14, at: now() - 900, trusted: true }, { kind: 'net', target: 'docs.python.org', reason: 'web_extract', count: 1, at: now() - 2000, trusted: false }],
  net: { mode: 'manual', own: false, allow: [], deny: [] }, project: { path: '/Users/me/src/weather-app', folder: '/Users/me/src/weather-app' },
  files: [{ id: 1, path: '/Users/me/Documents/reference/API docs with a very long folder name/v2', mode: 'ro', usable: true, links: { outside: 2, examples: ['/Users/me/Documents/reference/API docs with a very long folder name/v2/id_ed25519', '/Users/me/Documents/reference/x/notes.txt'], complete: true } }, { id: 2, path: '/Users/me/old', mode: 'rw', usable: false }],
  denials: [{ kind: 'net', target: 'api.weather.example', count: 6, at: now() - 20, reason: '' }, { kind: 'file', target: '/Users/me/Documents/drafts/budget.xlsx', count: 1, at: now() - 400, reason: 'read' }, { kind: 'file', target: '/Users/me/.zshrc', count: 1, at: now() - 4000, reason: 'write' }] }
window.calls = []
const OFF = new Set(), SITES_OFF = { allow: [], deny: [], trusted: [] }, STD = ['/Applications', '/opt/homebrew', '/usr/local'], LOGS = ['/Library/Logs', '/private/var/log']
const COMMON = { mode: 'manual', allow: ['github.com'], deny: ['ads.example.com'], files: [{ path: '/Users/me/.nvm', mode: 'ro', usable: true, links: { outside: 0, examples: [], complete: false } }] }
const shared = { home: '/Users/me', siblings: ['/Users/me/src/weather-api'] }
// the rights of a chat not started yet
const fresh = () => ({ active: true, taint: null, terminal: { value: 'on', own: false }, search: { value: 'on', own: false }, host: { value: 'approve', own: false }, net: { mode: 'manual', own: false, allow: [], deny: [] }, project: null, files: [], denials: [], draft: { set: false, project: '/Users/me/src/weather-app' }, project_mode: 'rw' })
const LIVE = S; let D = fresh(), draftName = null
export const host = {
  revealPane: id => window.calls.push(['reveal', id]),
  paneVisibility: () => ({ get: () => window.paneShown === true }),
  navigate: to => window.calls.push(['navigate', to]),
  state: { focusedSessionId: window.$sid = atom('local-1'), focusedStoredSessionId: window.$stored = atom('local-1'), cwd: window.$cwd = atom('/Users/me/src/weather-app') },
  notify: n => { window.calls.push(['notify', n.message]); document.getElementById('toast').textContent = (n.title ? n.title + ': ' : '') + n.message },
  request: async (m, p) => {
    window.calls.push([m, p])
    if (m.endsWith('policy.command')) return { text: window.gone ? null : SCRIPT }
    if (m.endsWith('reveal')) return { ok: true }
    if (m.endsWith('pick')) return { chosen: await window.chosen ?? [] }
    if (p.action === 'instructions') (p.draft ? D : LIVE).instructions = p.value.trim()
    if (window.down) throw new Error('Method not found')
    if (m.endsWith('check') && p.files) return { closed: [], files: p.files.filter(x => !x.startsWith('/Users/me/src/weather-app')) }
    if (m.endsWith('check')) return { closed: p.paths.filter(x => !x.startsWith('/Users/me/src/weather-app')).map(raw => ({ raw, path: raw.replace(/\/$/, ''), secret: false })), home: '/Users/me', project: '/Users/me/src/weather-app', taint: false }
    if (p.draft && p.draft !== draftName) { D = fresh(); draftName = p.draft }
    const S = p.draft ? D : LIVE
    if (p.action === 'reset') { if (p.draft) D = fresh(); else { OFF.clear(); for (const k in SITES_OFF) SITES_OFF[k] = []; Object.assign(S, { files: [], net: fresh().net, terminal: fresh().terminal, host: fresh().host, search: fresh().search, quiet: false, quiet_mcp: false, refuse_files: false, project_mode: 'rw' }) } }
    if (p.draft && m.endsWith('change') && !['arm', 'reset'].includes(p.action)) S.draft.set = true
    if (m.endsWith('badges')) return { badges: { 'local-1': { terminal: S.terminal.value, host: S.host.value, net: S.net.mode, taint: !!S.taint, quiet: S.quiet }, 'local-2': { terminal: 'off', host: 'on', net: 'all', taint: false } } }
    if (m.endsWith('output')) { const text = S.printed[p.run]; return text === undefined ? { known: false } : { known: true, exit: S.exits[p.run] ?? null, mark: String(text.length), ...(p.seen === String(text.length) ? {} : { text }) } }
    if (m.endsWith('change')) {
      const a = p.action
      if (a === 'mcp') S.mcp = S.mcp.map(s => (s.name === p.name ? { ...s, value: p.value } : s))
      else if (a === 'safe_mcp') S.mcp = S.mcp.map(s => (s.name === p.name ? { ...s, safe: p.value } : s))
      else if (a === 'common_mcp') S.mcp = S.mcp.map(s => (s.name === p.name ? { ...s, common: p.value } : s))
      else if (a === 'trusted_site') { const t = S.trusted; t.own = t.own.filter(h => h !== p.host); t.common = t.common.filter(h => h !== p.host); if (p.verb === 'add') t[p.scope === 'all' ? 'common' : 'own'].push(p.host); if (p.verb === 'promote') t.common.push(p.host); if (p.verb === 'demote') t.own.push(p.host); S.visits = S.visits.map(v => (v.target === p.host ? { ...v, trusted: p.verb !== 'rm' } : v)) }
      else if (a === 'clear_visits') S.visits = []
      else if (a === 'clear_opened') S.opened = []
      else if (a === 'clear_commands') S.commands = []
      else if (a === 'clear_searches') S.searches = []
      else if (a === 'search') S.search = { value: p.value, own: true }
      else if (a === 'terminal' || a === 'host') S[a] = p.value === 'default' ? { value: a === 'host' ? 'approve' : 'on', own: false } : { value: p.value, own: true }
      else if (a === 'quiet' || a === 'quiet_mcp' || a === 'patient' || a === 'refuse_files') S[a] = p.value
      else if (a === 'net_mode') { if (S.search.value === 'on' || S.search.value === 'off' && p.value === 'all') S.search = { value: 'on', own: false }; S.net.mode = p.value === 'default' ? COMMON.mode : p.value; S.net.own = p.value !== 'default' }
      else if (a === 'net_host') { if (p.verb !== 'rm' && !/^[\w*.-]+\.\w+$/.test(p.host)) { const e = new Error('plugin failed'); e.data = { detail: `PolicyError: ${p.host} is not a site name like example.com or *.example.com` }; throw e } for (const k of ['allow', 'deny']) S.net[k] = S.net[k].filter(x => x.host !== p.host); if (p.verb !== 'rm') S.net[p.verb].push({ host: p.host, own: true }) }
      else if (a === 'open_site') { if (S.net.mode === 'off') S.net.mode = 'whitelist'; S.net.own = true; S.net.allow.push({ host: p.host, own: true }); S.denials = S.denials.filter(d => d.target !== p.host) }
      else if (a === 'common_site') { for (const k of ['allow', 'deny']) COMMON[k] = COMMON[k].filter(x => x !== p.host); if (p.verb !== 'rm') COMMON[p.verb].push(p.host) }
      else if (a === 'common_folder') { COMMON.files = COMMON.files.filter(f => f.path !== p.path); if (p.mode !== 'none') COMMON.files.push({ path: p.path, mode: p.mode, usable: true }) }
      else if (a === 'promote' && p.id) { const f = S.files.find(f => f.id === p.id); S.files = S.files.filter(x => x !== f); COMMON.files.push({ path: f.path, mode: f.mode, usable: true }) }
      else if (a === 'demote' && p.path) { const f = COMMON.files.find(f => f.path === p.path); COMMON.files = COMMON.files.filter(x => x !== f); OFF.delete(p.path); if (!S.files.some(x => x.path === p.path)) S.files.push({ id: 20, ...f }) }
      else if (a === 'demote') { for (const k of ['allow', 'deny']) if (COMMON[k].includes(p.host)) { COMMON[k] = COMMON[k].filter(x => x !== p.host); S.net[k].push({ host: p.host, own: true }) } }
      else if (a === 'site_here') { const l = SITES_OFF[p.list].filter(h => h !== p.host); SITES_OFF[p.list] = p.on ? l : [...l, p.host] }
      else if (a === 'common_here' && LOGS.includes(p.path)) { S.files = S.files.filter(f => f.path !== p.path); if (p.on) S.files.push({ id: 30, path: p.path, mode: 'ro', usable: true }) }
      else if (a === 'common_here') OFF[p.on ? 'delete' : 'add'](p.path)
      else if (a === 'project_mode') S.project_mode = p.mode
      else if (a === 'common_net_mode') COMMON.mode = p.value
      else if (a === 'attach') { S.files = S.files.filter(f => f.path !== p.path); S.files.unshift({ id: 9, path: p.path, mode: p.mode, usable: true }); S.denials = S.denials.filter(d => d.target !== p.path) }
      else if (a === 'revoke') S.files = S.files.filter(f => f.id !== p.id)
      else if (a === 'trust') S.taint = null
      else if (a === 'clear_denials') S.denials = []
      else if (a === 'stop') { S.jobs = p.id ? S.jobs.filter(j => j.id !== p.id) : []; return { stopped: 2 } }
    }
    const out = structuredClone(p.draft ? D : S)
    for (const k of ['allow', 'deny']) out.net[k] = [...COMMON[k].filter(h => !SITES_OFF[k].includes(h)).map(h => ({ host: h, own: false })), ...out.net[k]]
    if (out.net.mode === 'off' || (!out.search.own && out.net.mode === 'whitelist')) out.search.value = 'off'
    for (const f of out.files) f.common = COMMON.files.find(c => c.path === f.path)?.mode ?? null
    return { ...out, ...shared, sites_off: structuredClone(SITES_OFF), common: { ...structuredClone(COMMON), files: COMMON.files.map(f => ({ ...f, on: !OFF.has(f.path), own: out.files.some(o => o.path === f.path) })), system: [...STD.map(path => ({ path, on: !OFF.has(path) })), ...LOGS.map(path => ({ path, on: out.files.some(f => f.path === path) }))], macos: ['/System', '/Library', '/usr', '/bin', '/sbin', '/etc'] } }
  }
}
