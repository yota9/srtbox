// What Seatbelt refused, read from the system log. srt has a monitor of its own, but it reports one refusal per chunk of the
// log's output: of two that arrive together the second is lost, and with it the question or the explanation it was due.
import { spawn } from 'node:child_process'
import { StringDecoder } from 'node:string_decoder'

const NOISE = /mDNSResponder|mach-lookup com\.apple\.(diagnosticd|analyticsd)/ // the same as srt leaves out
const START_MS = 2000

/** The end of every tag this srt process puts into its rules, taken from a command it wrapped. */
export function tagSuffix(wrapped) {
  const found = wrapped.match(/CMD64_[A-Za-z0-9+/=]+_END(_\w+_SBX)/)
  if (!found) throw new Error('this srt release tags its rules differently; refusals cannot be explained')
  return found[1]
}

/** Feed it the log's output in any pieces; `report(line, encodedCommand)` is called for each refusal: its line, then its tag. */
export function parser(report) {
  let rest = '', refusal = null
  return chunk => {
    const lines = (rest + chunk).split('\n')
    rest = lines.pop()
    for (const line of lines) {
      const tag = line.match(/^CMD64_(.+?)_END/)
      if (tag) {
        if (refusal && !NOISE.test(refusal)) report(refusal, tag[1])
        refusal = null
      } else if (line.includes('deny')) refusal = line.match(/Sandbox:\s+(.+)$/)?.[1] ?? refusal
    }
  }
}

/** Resolves to a function that stops it, once the log is being read (some 10 ms): what is refused before that is not seen. */
export async function watchRefusals(suffix, report, log = () => {}) {
  const child = spawn('/usr/bin/log', ['stream', '--predicate', `(eventMessage ENDSWITH "${suffix}")`, '--style', 'compact'],
    { stdio: ['ignore', 'pipe', 'ignore'] })
  const decoder = new StringDecoder('utf8'), feed = parser(report)
  let timer, stopped = false
  await new Promise(ready => {
    timer = setTimeout(ready, START_MS)
    child.stdout.on('data', data => { ready(); feed(decoder.write(data)) }) // it starts with a header
    child.on('error', e => { log(`cannot read the system log: ${e.message}`); ready() })
    child.on('exit', code => { if (!stopped) log(`the system log stream ended (${code})`); ready() })
  })
  clearTimeout(timer)
  const stop = () => { stopped = true; child.kill() }
  process.once('exit', stop)
  return stop
}
