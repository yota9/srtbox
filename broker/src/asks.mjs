// Pending questions to the human: one per host:port, always ending in a deny unless a human allowed it.
export class Asks {
  #pending = new Map(); #cache = new Map(); #n = 0
  constructor({ emit, timeoutMs = 90_000, denyTtlMs = 30_000, now = Date.now }) {
    Object.assign(this, { emit, timeoutMs, denyTtlMs, now })
  }
  get size() { return this.#pending.size }

  /** Resolves to true or {allow:false, reason}. Retries of one host share the pending question and its answer. */
  ask(host, port) {
    const key = `${host.toLowerCase()}:${port}`
    const hit = this.#cache.get(key)
    if (hit && hit.until > this.now()) return Promise.resolve(hit.answer)
    this.#cache.delete(key)
    const open = this.#pending.get(key)
    if (open) return open.promise
    const entry = { id: `ask-${++this.#n}`, key, host, port }
    entry.promise = new Promise(resolve => { entry.resolve = resolve })
    this.#pending.set(key, entry)
    entry.timer = setTimeout(() => {
      this.#settle(entry, deny(`no answer about ${host}; allow it in the Permissions panel and retry`), this.denyTtlMs, 'timeout')
    }, this.timeoutMs)
    if (!this.emit({ event: 'ask', ask_id: entry.id, host, port })) {
      this.#settle(entry, deny('nobody is connected to answer; allow it in the Permissions panel and retry'), 0)
    }
    return entry.promise
  }

  reply({ ask_id, allow, reason, ttl }) {
    const entry = [...this.#pending.values()].find(e => e.id === ask_id)
    if (!entry) return false
    const given = Number.isFinite(ttl) && ttl >= 0 ? Math.min(ttl, 3600) * 1000 : undefined
    // Only a literal true allows: any other value is a deny.
    if (allow === true) this.#settle(entry, true, given ?? 0)
    else this.#settle(entry, deny(typeof reason === 'string' && reason ? reason : `${entry.host} was denied by the user`), given ?? this.denyTtlMs)
    return true
  }

  /** A new policy drops remembered answers; a question it now answers is closed with that answer. */
  policyChanged(judge) {
    this.#cache.clear()
    for (const e of [...this.#pending.values()]) {
      const verdict = judge(e)
      if (verdict !== 'ask') this.#settle(e, verdict, 0, 'policy')
    }
  }
  denyAll(reason) { for (const e of [...this.#pending.values()]) this.#settle(e, deny(reason), 0, 'closed') }

  #settle(entry, answer, ttlMs, why) {
    if (this.#pending.get(entry.key) !== entry) return
    this.#pending.delete(entry.key); clearTimeout(entry.timer)
    if (ttlMs > 0) this.#cache.set(entry.key, { answer, until: this.now() + ttlMs })
    if (why) this.emit({ event: 'ask_closed', ask_id: entry.id, why }) // lets the UI drop a stale dialog
    entry.resolve(answer)
  }
}
export const deny = reason => ({ allow: false, reason })
