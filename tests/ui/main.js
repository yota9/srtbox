import { jsx, jsxs } from 'react/jsx-runtime'
import { createRoot } from 'react-dom/client'
import { QueryClientProvider } from '@tanstack/react-query'
import { TooltipProvider } from '@/components/ui/tooltip'
import { ThemeProvider } from '@/themes/context'
import plugin from '../../desktop/plugin.js'
import { queryClient } from '@hermes/plugin-sdk'
const reg = []; const ev = {}
plugin.register({ runAction: id => { window.calls.push(['action', id]); return Promise.resolve({ ok: true }) }, i18n: { register: () => {}, t: key => (key === 'lang' ? new URLSearchParams(location.search).get('lang') || 'ru' : key) }, storage: { get: (k, d) => JSON.parse(localStorage.getItem(`p:${k}`) ?? JSON.stringify(d)), set: (k, v) => localStorage.setItem(`p:${k}`, JSON.stringify(v)) }, register: c => reg.push(c), onEvent: (t, f) => { ev[t] = f }, setTimeout: (f, ms) => { const t = setTimeout(f, ms); return () => clearTimeout(t) }, setInterval: () => () => {}, onDispose: () => {}, onRequest: (n, f) => { window.ask = payload => { const c = new AbortController(); window.stop = () => c.abort(); return f({ payload: { seconds: 60, taint: false, project: '/Users/me/src/weather-app', ...payload }, sessionId: 'local-1', windowShowsSession: true, windowServesProfile: true, signal: c.signal, decline: () => 'declined' }) } },
  files: { requestFolder: async () => ({ ok: true, folder: { id: 'f', path: '/Users/me/Documents/reference' } }), release: async id => { window.calls.push(['release', id]); return true } } })
window.ev = ev; window.send = (text, attachments) => reg.find(c => c.id === 'new-chat').data.handler({ text, attachments }); window.reg = reg
const pane = reg.find(c => c.area === 'panes'), marks = reg.find(c => c.id === 'marks')
const row = (id, t) => jsxs('div', { className: 'flex items-center gap-2 text-sm py-1', children: [t, marks.data.render({ sessionId: id })] }, id)
createRoot(document.getElementById('root')).render(jsx(ThemeProvider, { children: jsx(QueryClientProvider, { client: queryClient, children: jsx(TooltipProvider, { children: jsxs('div', { style: { display: 'flex', height: '100vh' }, children: [
  jsxs('div', { style: { width: 260, padding: 12 }, children: [row('local-1', 'Weather app'), row('local-2', 'Research'), row('local-3', 'Plain chat'), jsx('div', { id: 'toast', style: { marginTop: 20, fontSize: 12 } })] }),
  jsx('div', { style: { width: 320, height: '100%', borderLeft: '1px solid var(--ui-stroke-secondary)' }, children: pane.render() }), ...reg.filter(c => c.id.startsWith('ask-')).map(c => jsx('div', { children: c.render() }, c.id))] }) }) }) }))
// ?ask={"kind":"site","target":"example.com"} opens a question window on load, for screenshots.
// The page follows the system theme, as Hermes does; for the dark one start Chrome with --force-dark-mode.
const demo = new URLSearchParams(location.search).get('ask'); if (demo) { setTimeout(() => window.ask(JSON.parse(demo)), 300); setTimeout(() => document.activeElement?.blur(), 1500) }
