// Integration: a real broker process, real Seatbelt, real internet (github.com, pypi.org).
import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { connect } from 'node:net'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, before, test } from 'node:test'
import { fileURLToPath } from 'node:url'

const MAIN = join(dirname(fileURLToPath(import.meta.url)), '../src/main.mjs')
const sleep = ms => new Promise(r => setTimeout(r, ms))
let root, ws, outside, scratch, gateway, port

class Client {
  events = []; #wait = new Map(); #n = 0; #cmd = 0
  static async start(args = []) {
    const c = new Client(); c.dir = mkdtempSync(join('/private/tmp', 'srtb-')); c.sock = join(c.dir, 's')
    c.proc = spawn(process.execPath, [MAIN, '--socket', c.sock, ...args], { stdio: ['pipe', 'pipe', 'pipe'], cwd: '/' })
    c.stderr = ''; c.proc.stderr.on('data', d => { c.stderr += d })
    c.exited = new Promise(r => c.proc.on('exit', r))
    await new Promise((res, rej) => { c.proc.stdout.once('data', res); c.exited.then(() => rej(new Error(c.stderr))) })
    await c.connect(); return c
  }
  async connect() {
    this.conn = connect(this.sock); let buf = ''
    this.conn.on('error', () => {}).on('data', d => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { const m = JSON.parse(buf.slice(0, i)); buf = buf.slice(i + 1)
      if (m.id && this.#wait.has(m.id)) this.#wait.get(m.id)(m); else { this.events.push(m); this.onEvent?.(m) } } })
    await new Promise(r => this.conn.once('connect', r))
  }
  call(op, body = {}) { const id = `r${++this.#n}`; return new Promise(r => { this.#wait.set(id, r); this.conn.write(JSON.stringify({ id, op, ...body }) + '\n') }) }
  async net(mode, extra) { const r = await this.call('set_net', { mode, ...extra }); assert.ok(r.ok, r.error) }
  async run(command, fs = { allowWrite: [ws], scratch: [scratch] }) {
    const cmd_id = `c${++this.#cmd}`, r = await this.call('wrap', { cmd_id, command, fs }); assert.ok(r.ok, r.error)
    return new Promise(res => { const p = spawn('/bin/bash', ['-c', r.wrapped], { cwd: ws, env: { PATH: process.env.PATH, HOME: homedir(), TMPDIR: scratch } }); let out = ''
      p.stdout.on('data', d => { out += d }); p.stderr.on('data', d => { out += d }); p.on('close', code => res({ code, out: out.trim(), cmd_id })) })
  }
  curl(url, opt = '') { return this.run(`curl -sS -m 25 -o /dev/null -w '%{http_code}' ${opt} ${url}`) }
  async stop() { this.proc.stdin.end(); await this.exited; rmSync(this.dir, { recursive: true, force: true }) }
}
let b
before(async () => {
  root = mkdtempSync(join(homedir(), '.srtbox-test-')); [ws, outside, scratch] = ['ws', 'outside', 'scratch'].map(n => { const d = join(root, n); mkdirSync(d); return d })
  spawnSync('git', ['init', '-q', ws]); writeFileSync(join(outside, 'secret'), 'TOPSECRET')
  gateway = createServer((_, r) => r.end('GATEWAY')); await new Promise(r => gateway.listen(0, '127.0.0.1', r)); port = gateway.address().port
  b = await Client.start()
})
after(async () => { await b?.stop(); gateway?.close(); if (root?.startsWith(join(homedir(), '.srtbox-test-'))) rmSync(root, { recursive: true, force: true }) })
const spawnAsync = cmd => new Promise(res => { const p = spawn('/bin/bash', ['-c', cmd], { cwd: ws, env: { PATH: process.env.PATH, HOME: homedir(), TMPDIR: scratch } }); let o = ''; for (const s of [p.stdout, p.stderr]) s.on('data', d => { o += d }); p.on('close', () => res(o)) })
const ok = r => assert.equal(r.code, 0, r.out), blocked = r => { assert.notEqual(r.code, 0, r.out); assert.match(r.out, /403|Operation not permitted|connect/i) }

test('off is the starting mode', async () => { assert.equal((await b.call('status')).net.mode, 'off'); blocked(await b.curl('https://github.com')) })
test('all: internet yes, this machine no', async () => {
  await b.net('all'); ok(await b.curl('https://github.com'))
  for (const h of ['127.0.0.1', '127.1', '2130706433', 'localhost', '[::ffff:127.0.0.1]']) {
    const r = await b.run(`curl -sS -m 8 --noproxy '' 'http://${h}:${port}/'; curl -sS -m 8 --noproxy '*' 'http://${h}:${port}/'; curl -sS -m 8 --noproxy '' -x "$ALL_PROXY" 'http://${h}:${port}/'`)
    assert.ok(!r.out.includes('GATEWAY'), `${h}: ${r.out}`)
  }
})
test('blacklist', async () => { await b.net('blacklist', { deny: ['github.com'] }); blocked(await b.curl('https://github.com')); ok(await b.curl('https://pypi.org')) })
test('whitelist', async () => { await b.net('whitelist', { allow: ['github.com'] }); ok(await b.curl('https://github.com')); blocked(await b.curl('https://pypi.org')) })
test('manual: allow, deny with a reason, deny list', async () => {
  await b.net('manual', { deny: ['example.org'] }); const asked = []
  b.onEvent = m => { if (m.event === 'ask') { asked.push(m.host); setTimeout(() => b.call('ask_reply', { ask_id: m.ask_id, allow: m.host === 'github.com', reason: 'nope-reason' }), 300) } }
  ok(await b.curl('https://github.com'))
  const d = await b.curl('https://pypi.org'); blocked(d); blocked(await b.curl('https://example.org')); blocked(await b.curl(`http://127.0.0.1:${port}`, "--fail --noproxy ''"))
  b.onEvent = null
  assert.deepEqual(asked, ['github.com', 'pypi.org'])
  await sleep(200)
  assert.ok(b.events.some(e => e.event === 'violation' && e.cmd_id === d.cmd_id && e.line.includes('nope-reason')), JSON.stringify(b.events.slice(-5)))
})
test('no refusal is lost when many come together, from the first command on', async () => {
  const c = await Client.start()
  try {
    const runs = await Promise.all(Array.from({ length: 40 }, (_, i) => c.run(`cat ${outside}/secret; nc -l 127.0.0.1 ${21000 + i}`)))
    const missing = () => runs.filter((r, i) => !['outside/secret', `network-bind local:*:${21000 + i}`].every(w => c.events.some(e => e.event === 'violation' && e.cmd_id === r.cmd_id && e.line.endsWith(w))))
    for (let i = 0; i < 30 && missing().length; i++) await sleep(100)
    assert.deepEqual(missing().map(r => r.cmd_id), []); assert.equal(c.stderr, '')
  } finally { await c.stop() }
})
test('every connection to a site is reported, in every mode, and nothing refused is', async () => {
  const seen = () => b.events.filter(e => e.event === 'connected').map(e => `${e.host}:${e.port}`)
  // Answered at once: a question left open would be settled by the next mode, and its connection counted there.
  b.onEvent = m => { if (m.event === 'ask') b.call('ask_reply', { ask_id: m.ask_id, allow: false }) }
  for (const [mode, x] of [['whitelist', { allow: ['github.com', '*.github.com'] }], ['manual', { allow: ['github.com'] }], ['all', {}], ['blacklist', { deny: ['pypi.org'] }]]) {
    await b.net(mode, x); b.events.length = 0
    ok(await b.curl('https://github.com')); ok(await b.curl('https://github.com')); await b.curl('https://pypi.org'); await b.curl(`http://127.0.0.1:${port}`, "--noproxy ''")
    if (mode === 'whitelist') ok(await b.curl('https://api.github.com'))
    await sleep(100)
    assert.deepEqual(seen(), ['github.com:443', 'github.com:443', ...(mode === 'all' ? ['pypi.org:443'] : []), ...(mode === 'whitelist' ? ['api.github.com:443'] : [])], mode)
  }
  b.onEvent = null
  await b.net('off'); b.events.length = 0; blocked(await b.curl('https://github.com')); assert.deepEqual(seen(), [])
})
test('manual: pip retries raise one question per host', async () => {
  await b.net('off'); await b.net('manual'); const asked = []
  b.onEvent = m => { if (m.event === 'ask') { asked.push(m.host); setTimeout(() => b.call('ask_reply', { ask_id: m.ask_id, allow: true, ttl: 60 }), 20_000) } }
  const r = await b.run(`PIP_USE_DEPRECATED=legacy-certs python3 -m pip download --no-deps --no-cache-dir --disable-pip-version-check -d ${scratch}/pip six`); b.onEvent = null
  ok(r); assert.deepEqual(asked, ['pypi.org', 'files.pythonhosted.org'])
})
test('a mode switch reaches a running process', async () => {
  await b.net('off'); const p = b.run('for i in 1 2 3 4 5 6 7 8 9; do curl -s -m 5 -o /dev/null -w "%{http_connect} " https://github.com; sleep 0.6; done')
  await sleep(1800); await b.net('all'); await sleep(2200); await b.net('off')
  assert.match((await p).out, /^403 .*200 .*403$/)
})
test('a refused set_net keeps the old policy', async () => {
  await b.net('whitelist', { allow: ['github.com'] }); assert.equal((await b.call('set_net', { mode: 'whitelist', allow: ['*'] })).ok, false)
  assert.deepEqual((await b.call('status')).net.allow, ['github.com'])
})
test('files: grants only, protected names stay read-only', async () => {
  ok(await b.run('echo hi > a && cat a')); blocked(await b.run(`cat ${outside}/secret`)); blocked(await b.run(`echo x > ${outside}/x`)); blocked(await b.run('ls ~/.ssh'))
  for (const f of ['.git/hooks/pre-commit', '.git/config', '.zshrc', '.mcp.json', '.GIT/hooks/x', '.ZSHRC', '.Mcp.json']) blocked(await b.run(`echo x >> ${f}`))
  blocked(await b.run('mv .git g2')); blocked(await b.run('mkdir -p sub/.vscode && echo x > sub/.vscode/tasks.json'))
  ok(await b.run('git add a && git -c user.name=t -c user.email=t@t commit -qm t')); ok(await b.run(`git init -q ${scratch}/r && echo x > ${scratch}/r/.git/hooks/h`))
  ok(await b.run(`cat ${outside}/secret`, { allowRead: [outside] })); blocked(await b.run(`echo x > ${outside}/x`, { allowRead: [outside] }))
  assert.ok(!existsSync(join(outside, 'x')))
  blocked(await b.run('mkdir -p /private/tmp/claude; echo x > /private/tmp/claude/srtbox-test'))
})
test('submodule and worktree git settings stay read-only too', async () => {
  for (const r of ['.git/modules/dtc', '.git/modules/tests/fp/soft', 'qemu/.git/modules/ui/key']) {
    mkdirSync(join(ws, r, 'hooks'), { recursive: true }); writeFileSync(join(ws, r, 'config'), '[core]\n')
    blocked(await b.run(`echo x >> ${r}/config`)); blocked(await b.run(`echo x > ${r}/hooks/post-checkout`)); ok(await b.run(`echo x > ${r}/index`))
  }
  blocked(await b.run('echo x > .git/config.worktree')); blocked(await b.run('mkdir -p .git/worktrees/w && echo x > .git/worktrees/w/config.worktree'))
})
test('one port of this machine can be opened, and only that one', async () => {
  const other = createServer((_, r) => r.end('OTHER')); await new Promise(r => other.listen(0, '127.0.0.1', r)); const op = other.address().port
  try {
    for (const mode of ['off', 'manual', 'all']) {
      await b.net(mode); const go = async (h, p, ports) => { const cmd_id = `lp${Math.random().toString(36).slice(2)}`, r = await b.call('wrap', { cmd_id, command: `curl -sS -m 5 http://${h}:${p}`, fs: { scratch: [scratch] }, local_ports: ports }); assert.ok(r.ok, r.error)
        return spawnAsync(r.wrapped) }
      for (const h of ['localhost', '127.0.0.1']) { assert.match(await go(h, port, [port]), /GATEWAY/); assert.doesNotMatch(await go(h, op, [port]), /OTHER/); assert.doesNotMatch(await go(h, port, []), /GATEWAY/) }
    }
    for (const bad of [[0], [70000], ['80'], '80', [1.5], Array(65).fill(80), ['80")) (allow default) (("']]) assert.equal((await b.call('wrap', { cmd_id: 'p', command: 'true', local_ports: bad })).ok, false)
  } finally { other.close() }
})
test('a server may listen on an opened port only', async () => {
  await b.net('manual'); const free = 41000 + Math.floor(Math.random() * 2000)
  const serve = async (p, ports, listen = ports) => { const r = await b.call('wrap', { cmd_id: `sv${p}`, command: `${process.execPath} -e "const s=require('net').createServer(c=>c.end('SERVED')).listen(${p},'127.0.0.1',()=>{require('net').connect(${p},'127.0.0.1').on('data',d=>{console.log(String(d));s.close()})}).on('error',e=>{console.log(e.code);s.close()})"`, fs: { scratch: [scratch] }, local_ports: ports, listen_ports: listen }); assert.ok(r.ok, r.error); return spawnAsync(r.wrapped) }
  assert.match(await serve(free, [free]), /SERVED/); assert.doesNotMatch(await serve(free + 1, [free]), /SERVED/); assert.doesNotMatch(await serve(free, []), /SERVED/)
  assert.doesNotMatch(await serve(free, [free], []), /SERVED/, 'a port opened to connect to is not one to listen on')
  assert.equal((await b.call('wrap', { cmd_id: 'lp', command: 'true', listen_ports: [80] })).ok, false)
})
test('home network: asked in open modes, allowed when listed', async () => {
  const { judge, buildNet } = await import('../src/netpolicy.mjs'); const j = (mode, x = {}, h = '192.168.8.1', p = 80) => { const r = judge(buildNet({ mode, ...x }), h, p); return r.allow === false ? 'no' : r }
  assert.deepEqual(['off', 'whitelist', 'manual', 'blacklist', 'all'].map(m => j(m)), ['no', 'no', 'ask', 'ask', 'ask'])
  assert.deepEqual(['off', 'whitelist', 'manual', 'blacklist', 'all'].map(m => j(m, { allow: ['192.168.8.1:80'] })), ['no', true, true, true, true]); assert.equal(j('all', { allow: ['192.168.8.1:80'] }, '192.168.8.1', 22), 'ask')
  assert.equal(j('manual', { allow: ['a.com'], deny: ['a.com'] }, 'a.com'), 'no'); assert.equal(j('all', {}, '127.0.0.1'), 'no'); assert.equal(j('all', {}, 'a.com'), true)
})
test('allowing a site elsewhere answers the open question', async () => {
  await b.net('manual'); const asked = new Promise(r => { b.onEvent = m => m.event === 'ask' && r(m) }); const run = b.curl('https://github.com'); await asked
  await b.net('manual', { allow: ['github.com'] }); assert.match((await run).out, /200/); b.onEvent = undefined
})
test('a grant that became a symlink is refused', async () => {
  const sub = join(ws, 'sub2'); mkdirSync(sub); ok(await b.run(`rmdir sub2 && ln -s ${outside} sub2`))
  const r = await b.call('wrap', { cmd_id: 'l', command: 'true', fs: { allowWrite: [sub] } }); assert.equal(r.ok, false); assert.match(r.error, /leads to/)
  ok(await b.run('rm sub2'))
  const all = await b.run(`rm -rf ${ws}/; ls -d ${ws}`, { allowWrite: [ws], scratch: [scratch] }); ok(all) // the granted folder itself survives
})
test('the sandbox cannot reach the broker socket', async () => {
  const r = await b.run(`echo '{"id":"x","op":"set_net","mode":"all"}' | nc -U ${b.sock}`); assert.notEqual(r.code, 0); assert.notEqual((await b.call('status')).net.mode, 'all')
})
test('protocol: errors, one client, private socket', async () => {
  for (const [op, body] of [['nope'], ['constructor'], ['wrap', { cmd_id: 'a b', command: 'x' }], ['wrap', { cmd_id: 'a', command: '' }], ['wrap', { cmd_id: 'a', command: 'x', shell: '/tmp/sh' }], ['wrap', { cmd_id: 'a', command: 'x', fs: { allowWrite: ['~'] } }]]) assert.equal((await b.call(op, body)).ok, false, op)
  assert.equal(statSync(b.sock).mode & 0o777, 0o600)
  const second = await new Promise(r => connect(b.sock).on('data', d => r(String(d)))); assert.match(second, /another client/)
})
test('an unanswered question is denied after the timeout, and when Hermes disconnects', async () => {
  const c = await Client.start(['--ask-timeout-s', '2']); try {
    await c.net('manual'); const t = Date.now(); blocked(await c.curl('https://github.com')); assert.ok(Date.now() - t < 6000)
    const p = c.curl('https://pypi.org'); await sleep(500); c.conn.destroy(); blocked(await p); await c.connect(); assert.ok((await c.call('status')).ok)
  } finally { await c.stop() }
})
test('parent death, idling and shutdown end the broker; network then stays closed', async () => {
  const c = await Client.start(); await c.net('all')
  const first = await c.curl('https://github.com') // open while the broker lives, however long the site takes to answer
  const loop = c.run('for i in 1 2 3 4 5; do curl -s -m 4 -o /dev/null -w "%{http_code} " https://github.com; sleep 1; done'); await sleep(500)
  c.proc.stdin.end(); await c.exited; assert.ok(!existsSync(c.sock)); assert.equal(first.out, '200'); assert.match((await loop).out, /000$/); rmSync(c.dir, { recursive: true, force: true })
  const i = await Client.start(['--idle-minutes', '0.02']); await i.exited; assert.match(i.stderr, /idle/); rmSync(i.dir, { recursive: true, force: true })
  const s = await Client.start(); assert.ok((await s.call('shutdown')).ok); await s.exited; rmSync(s.dir, { recursive: true, force: true })
})
test('refuses a socket in a directory others can enter', () => {
  const r = spawnSync(process.execPath, [MAIN, '--socket', '/private/tmp/srtb-open.sock'], { encoding: 'utf8', input: '' }); assert.equal(r.status, 1); assert.match(r.stderr, /0700/)
})
