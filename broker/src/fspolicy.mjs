// Turns a chat's file grants into srt filesystem config.
import { realpathSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, isAbsolute, join, normalize, sep } from 'node:path'

// srt protects these names itself, but on macOS only under the manager's own cwd. Each writable root needs them spelled out.
export const PROTECTED_FILES = ['.gitconfig', '.gitmodules', '.bashrc', '.bash_profile', '.zshrc', '.zprofile', '.zshenv', '.zlogin',
  '.profile', '.ripgreprc', '.mcp.json', '.git/config']
export const PROTECTED_DIRS = ['.vscode', '.idea', '.claude/commands', '.claude/agents', '.git/hooks']
// Submodules and worktrees keep their own config and hooks deeper in .git, at any depth. srt does not cover these.
const PROTECTED_GIT = ['modules/**/config', 'modules/**/hooks', 'modules/**/hooks/**', '**/config.worktree', 'config.worktree']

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
 * fs: {allowRead, allowWrite, denyRead, denyWrite, scratch, guard}. `scratch` is the chat's private temp dir: writable,
 * without protected names, so `git clone` works there. The home directory is always hidden except for what is granted.
 */
export function buildFs(fs = {}) {
  if (!fs || typeof fs !== 'object' || Array.isArray(fs)) throw new Error('fs must be an object')
  const unknown = Object.keys(fs).filter(k => !['allowRead', 'allowWrite', 'denyRead', 'denyWrite', 'scratch', 'guard'].includes(k))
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
    if ([...PROTECTED_FILES, ...PROTECTED_DIRS].some(n => `${p}/`.toLowerCase().includes(`/${n}/`))) throw new Error(`${p} is a protected location`)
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
      ...denyWrite.map(literal)],
  }
}
