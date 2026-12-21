// The MCP launcher with real Seatbelt: a stdio server keeps its pipes and gets only the rights named on its command line.
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, before, test } from 'node:test'
import { fileURLToPath } from 'node:url'

const BIN = join(dirname(fileURLToPath(import.meta.url)), '../bin/srt-mcp')
let root, lib, data, gateway, port
before(async () => {
  root = mkdtempSync(join(homedir(), '.srt-mcp-test-')); lib = join(root, 'my lib'); data = join(root, 'data')
  mkdirSync(lib); mkdirSync(data); writeFileSync(join(lib, 'a.txt'), 'BOOK'); writeFileSync(join(root, 'secret'), 'SECRET'); symlinkSync(lib, join(root, 'link'))
  gateway = createServer((q, r) => r.end('GATEWAY')); await new Promise(r => gateway.listen(0, '127.0.0.1', r)); port = gateway.address().port
})
after(() => { gateway.close(); rmSync(root, { recursive: true, force: true }) })

function start(args, env = {}) {
  const p = spawn(BIN, args, { env: { PATH: process.env.PATH, HOME: homedir(), HERMES_HOME: '/x', ...env } })
  p.out = ''; p.err = ''; p.stdout.on('data', d => { p.out += d }); p.stderr.on('data', d => { p.err += d })
  p.done = new Promise(r => p.on('close', (code, signal) => r({ code, signal, out: p.out, err: p.err })))
  return p
}
const sh = async (script, ...rights) => { const p = start([...rights, '--', 'bash', '-c', script]); p.stdin.end(); return p.done }

test('stdin, stdout, arguments and exit code pass through', async () => {
  const p = start(['--', 'bash', '-c', 'read l; echo "got $l [$1] $KEY ${HERMES_HOME:-none}"; exit 7', 'x', `a 'b" $c`], { KEY: 'v' })
  p.stdin.write('hello\n')
  const r = await p.done
  assert.equal(r.out, `got hello [a 'b" $c] v none\n`); assert.equal(r.code, 7)
})
test('only the named folders are open, also through a link', async () => {
  const rights = ['--read', join(root, 'link'), '--write', data]
  assert.match((await sh(`cat '${lib}/a.txt'; echo x > '${data}/w'; echo t > "$TMPDIR/t" && echo tmp-ok`, ...rights)).out, /BOOK[^]*tmp-ok/); assert.ok(existsSync(join(data, 'w')))
  for (const c of [`cat '${root}/secret'`, `ls ~/.ssh`, `ls ~/.hermes`, `echo x > '${lib}/no'`, `echo x > '${root}/no'`, `ls /Volumes`]) {
    const r = await sh(c, ...rights); assert.notEqual(r.code, 0, c); assert.doesNotMatch(r.out, /SECRET/)
  }
  assert.ok(!existsSync(join(lib, 'no')) && !existsSync(join(root, 'no')))
})
test('letter case does not open the home folder', async () => {
  for (const p of ['/users', homedir().replace('/Users/', '/users/')]) { const r = await sh('echo RAN', '--read', p); assert.notEqual(r.code, 0); assert.match(r.err, /home directory/) }
})
test('a program behind a link starts, and the link opens nothing else', async () => {
  const tool = join(root, 'tool'); writeFileSync(join(lib, 'run.sh'), `#!/bin/sh\ncat '${root}/secret' || echo STARTED`, { mode: 0o755 }); symlinkSync(join(lib, 'run.sh'), tool)
  const p = start(['--', tool]); p.stdin.end(); assert.equal((await p.done).out, 'STARTED\n')
})
test('the network is closed except for named sites; this machine always', async () => {
  const curl = u => `curl -sS -m 20 -o /dev/null -w 'code=%{http_code}' ${u}`
  assert.doesNotMatch((await sh(curl('https://github.com'))).out, /code=200/)
  assert.match((await sh(curl('https://github.com'), '--site', 'github.com')).out, /code=200/)
  assert.doesNotMatch((await sh(curl('https://pypi.org'), '--site', 'github.com')).out, /code=200/)
  assert.equal(await (await fetch(`http://127.0.0.1:${port}`)).text(), 'GATEWAY')
  for (const extra of ['', "--noproxy '*'"]) assert.doesNotMatch((await sh(`curl -sS -m 5 ${extra} http://127.0.0.1:${port}`, '--site', 'github.com')).out, /GATEWAY/)
})
test('a signal and a closed stdin end the server, and nothing is left behind', async () => {
  const tmp = () => readdirSync('/private/tmp').filter(n => n.startsWith('srtm-')).length, had = tmp()
  const p = start(['--', 'bash', '-c', 'echo pid=$$; exec sleep 60']); while (!p.out.includes('\n')) await new Promise(r => setTimeout(r, 50))
  const pid = Number(/pid=(\d+)/.exec(p.out)[1]); process.kill(pid, 0); p.kill('SIGTERM'); await p.done; assert.throws(() => process.kill(pid, 0))
  const q = start(['--', 'cat']); q.stdin.end(); assert.equal((await q.done).code, 0); assert.equal(tmp(), had)
})
test('a wrong request starts nothing', async () => {
  for (const a of [[], ['--read', lib], ['--'], ['--read', '/no/such', '--', 'echo', 'RAN'], ['--read', '~', '--', 'echo', 'RAN'], ['--write', homedir(), '--', 'echo', 'RAN'],
    ['--site', '*', '--', 'echo', 'RAN'], ['--site', 'localhost', '--', 'echo', 'RAN'], ['--open', 'x', '--', 'echo', 'RAN'], ['--', 'no-such-program']]) {
    const p = start(a); p.stdin.end(); const r = await p.done; assert.equal(r.code, 1, JSON.stringify(a)); assert.equal(r.out, ''); assert.match(r.err, /not started/)
  }
})
