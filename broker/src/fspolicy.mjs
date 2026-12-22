// Turns a chat's file grants into srt filesystem config.
import { realpathSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, isAbsolute, join, normalize, sep } from 'node:path'

// srt protects these names itself, but on macOS only under the manager's own cwd. Each writable root needs them spelled out.
export const PROTECTED_FILES = ['.gitconfig', '.gitmodules', '.bashrc', '.bash_profile', '.zshrc', '.zprofile', '.zshenv', '.zlogin',
  '.profile', '.ripgreprc', '.mcp.json', '.git/config']
export const PROTECTED_DIRS = ['.vscode', '.idea', '.claude/commands', '.claude/agents', '.git/hooks']
// Submodules and worktrees keep their own config and hooks deeper in .git, at any depth, and a commondir file makes git take both
// from any folder it names. srt does not cover these.
const PROTECTED_GIT = ['modules/**/config', 'modules/**/hooks', 'modules/**/hooks/**', '**/config.worktree', 'config.worktree', '**/commondir', 'commondir']
const IN_GIT = /\/\.git\/(.*\/)?(config|config\.worktree|commondir|hooks)\//
const PROTECTED_PARENTS = [...new Set(PROTECTED_DIRS.filter(d => d.includes('/')).map(d => dirname(d)))].filter(d => d !== '.git')

const literal = path => ({ path, literal: true })
const within = (p, root) => p === root || p.startsWith(root === sep ? sep : root + sep)

function resolvePath(p, field) {
  if (typeof p !== 'string' || !p) throw new Error(`${field}: expected a path`)
  const full = p === '~' ? homedir() : p.startsWith('~/') ? join(homedir(), p.slice(2)) : p
  if (!isAbsolute(full) || full.includes('\0')) throw new Error(`${field}: ${JSON.stringify(p)} is not an absolute path`)
  const norm = normalize(full).replace(/(.)\/+$/, '$1')
  // native: letters as on the disk. macOS does not tell /users from /Users, and the plain one returns the path as written.
  try { return realpathSync.native(norm) } catch { return norm }
}

const GRANTS = ['allowRead', 'allowWrite', 'scratch']

function list(v, key) {
  const field = `fs.${key}`
  if (v === undefined) return []
  if (!Array.isArray(v)) throw new Error(`${field} must be a list`)
  return [...new Set(v.map(p => {
    const real = resolvePath(p, field)
    // A grant names the folder the human saw. If it resolves elsewhere now, a command may have put a symlink there.
    if (GRANTS.includes(key) && real !== p) throw new Error(`${field}: ${p} leads to ${real}; grant the real path`)
    return real
  }))]
}

function protectedUnder(root) {
  if (/\/\.git(\/|$)/i.test(root)) { // a folder of git's own, opened by itself: for a worktree, say
    return ['config', 'config.worktree', 'commondir', 'hooks'].flatMap(n => [literal(join(root, n)), `${root}/**/${n}`]).concat(`${root}/**/hooks/**`)
  }
  return [...PROTECTED_FILES.flatMap(f => [literal(join(root, f)), `${root}/**/${f}`]),
    ...PROTECTED_DIRS.flatMap(d => [literal(join(root, d)), `${root}/**/${d}`, `${root}/**/${d}/**`]),
    ...PROTECTED_GIT.flatMap(g => [`${root}/.git/${g}`, `${root}/**/.git/${g}`])]
}

// Hermes' write_file and patch write a temporary file next to the target and rename it over, so a file granted alone needs that
// name in its folder as well (tools/builtin/files/operations.py, _atomic_write). A pattern: the names hold no * ? [ ] { }.
const besideFile = path => `${dirname(path)}/.hermes-tmp.*`
const isFile = path => { try { return statSync(path).isFile() } catch { return false } }

// Relative names such as AGENTS.md or .github/workflows: plain words, no way up or out.
const GUARD_NAME = /^(?!.*(?:^|\/)\.\.?(?:\/|$))[\w.-]+(?:\/[\w.-]+)*$/

function guardUnder(root, names) {
  return names.flatMap(n => [literal(join(root, n)), `${root}/**/${n}`, `${root}/**/${n}/**`])
}

/**
 * fs: {allowRead, allowWrite, denyRead, denyWrite, scratch, guard, locked, repos}. `scratch` is the chat's private temp dir: writable,
 * without protected names, so `git clone` works there. The home directory is always hidden except for what is granted.
 * `locked`: folders and files open for reading only inside a writable folder; what allowWrite names inside them stays writable.
 * `repos`: folders inside a writable one that hold a git repository; they stay where they are (both: lockFolders).
 */
export function buildFs(fs = {}) {
  if (!fs || typeof fs !== 'object' || Array.isArray(fs)) throw new Error('fs must be an object')
  const unknown = Object.keys(fs).filter(k => !['allowRead', 'allowWrite', 'denyRead', 'denyWrite', 'locked', 'repos', 'scratch', 'guard'].includes(k))
  if (unknown.length) throw new Error(`fs: unknown field ${unknown.join(', ')}`)
  const [allowRead, allowWrite, denyRead, denyWrite, scratch] =
    ['allowRead', 'allowWrite', 'denyRead', 'denyWrite', 'scratch'].map(k => list(fs[k], k))
  const guard = fs.guard ?? []
  if (!Array.isArray(guard) || guard.length > 64 || guard.some(n => typeof n !== 'string' || !GUARD_NAME.test(n))) {
    throw new Error('fs.guard must be a list of relative names')
  }
  const home = resolvePath('~', 'home')
  for (const p of [...allowRead, ...allowWrite, ...scratch]) {
    if (within(home, p)) throw new Error(`${p} contains the home directory and cannot be granted`)
  }
  for (const p of allowWrite) {
    if (/[*?[\]{}]/.test(p)) throw new Error(`${p}: a writable folder's path cannot contain * ? [ ] { }`)
    if ([...PROTECTED_FILES, ...PROTECTED_DIRS].some(n => `${p}/`.toLowerCase().includes(`/${n}/`)) || IN_GIT.test(`${p}/`.toLowerCase())
      || (/\/\.git$/i.test(p) && isFile(p))) throw new Error(`${p} is a protected location`)
  }
  const beside = [...new Set(allowWrite.filter(isFile).map(besideFile))]
  // Names are protected inside folders. For a file such rules match nothing, yet srt would forbid replacing the file itself.
  const folders = allowWrite.filter(p => !isFile(p))
  return {
    denyRead: [literal(home), ...denyRead.map(literal)],
    allowRead: [...[...new Set([...allowRead, ...allowWrite, ...scratch])].map(literal), ...beside],
    allowWrite: [...[...new Set([...allowWrite, ...scratch])].map(literal), ...beside],
    // srt opens this one to every command; chats must not share a folder.
    denyWrite: [literal('/private/tmp/claude'), ...folders.flatMap(protectedUnder), ...folders.flatMap(r => guardUnder(r, guard)),
      ...denyWrite.map(literal), ...splitLocks(fs).filter(l => !l.except.length).map(l => literal(l.path))],
  }
}

/** Each read-only path of `locked` with the writable ones inside it: [{path, except: [{path, file}]}]. */
function splitLocks(fs) {
  const writable = list(fs.allowWrite, 'allowWrite')
  return list(fs.locked, 'locked').filter(p => !writable.includes(p))
    .map(path => ({ path, except: writable.filter(w => within(w, path)).map(w => ({ path: w, file: isFile(w) })) }))
}

const regex = p => p.replace(/[\\^$.*+?()[\]{}|]/g, '\\$&')

/**
 * What srt's rules for names miss: they close .git/hooks, but not moving a whole .git, .claude or repository away and another in
 * its place. A .git may also be a file that names the real one, so it is closed for writing altogether; what is in the folder is not.
 */
function keepInPlace(fs, message) {
  const folders = list(fs.allowWrite, 'allowWrite').filter(p => !isFile(p))
  if (!folders.length) return []
  const named = names => folders.flatMap(r => names.map(n => `  (regex ${JSON.stringify(`^${regex(r)}/(.*/)?${regex(n)}$`)})`))
  const parents = (fs.guard ?? []).flatMap(n => n.split('/').slice(0, -1).map((_, i, all) => all.slice(0, i + 1).join('/')))
  const repos = list(fs.repos, 'repos').filter(p => folders.some(r => p !== r && within(p, r)))
  return ['(deny file-write* file-write-unlink file-write-create', ...named(['.git']), `  ${message}`,
    '(deny file-write-unlink file-write-create', ...named([...new Set([...PROTECTED_PARENTS, ...parents])]), ...repos.map(p => `  (literal ${JSON.stringify(p)})`), `  ${message}`]
}

/**
 * The nearest right wins: a folder open for writing, in it one for reading only, in that a file open for writing. For srt a deny
 * always beats an allow, so such a read-only folder gets a deny of its own that leaves out what is writable inside it. It goes
 * right after srt's allow, before srt's denies, which keep closing the protected names in there. The rules of keepInPlace go along.
 */
export function lockFolders(wrapped, fs = {}) {
  const locks = splitLocks(fs).filter(l => l.except.length)
  if (!list(fs.allowWrite, 'allowWrite').some(p => !isFile(p)) && !locks.length) return wrapped
  const allow = [...wrapped.matchAll(/\n; File write\n\(allow file-write\*\n(?:  \([^\n]*\n)*?  (\(with message "[^"\n]*"\)\))\n(?=\(deny file-write\*\n)/g)]
  if (allow.length !== 1) throw new Error('this srt release writes its file rules differently; the command was not run')
  const [{ 0: found, 1: message }] = allow
  const up = p => (dirname(p) === sep ? [] : [dirname(p), ...up(dirname(p))])
  const rules = locks.flatMap(({ path, except }) => [
    '(deny file-write* file-write-unlink file-write-create', `  (require-all (subpath ${JSON.stringify(path)})`,
    ...except.flatMap(e => [`    (require-not (subpath ${JSON.stringify(e.path)}))`,
      ...(e.file ? [`    (require-not (regex ${JSON.stringify(`^${regex(dirname(e.path))}/\\.hermes-tmp\\.[^/]*$`)}))`] : [])]), '  )', `  ${message}`,
    // Renaming a folder above would take the locked one out from under its rule.
    '(deny file-write-unlink file-write-create', ...up(path).map(p => `  (literal ${JSON.stringify(p)})`), `  ${message}`]).concat(keepInPlace(fs, message))
  const quoted = rules.join('\n').replaceAll("'", `'"'"'`) // the profile is one single-quoted word, quoted as srt does
  return wrapped.replace(found, () => `${found}${quoted}\n`)
}
