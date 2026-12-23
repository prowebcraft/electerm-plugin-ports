'use strict'

const test = require('node:test')
const assert = require('node:assert/strict')
const fs = require('fs')
const path = require('path')
const { DatabaseSync } = require('node:sqlite')
const { BookmarkSource } = require('../lib/bookmarks')
const { RuleStore } = require('../lib/rules')
const { tempDir } = require('./helpers')

const encrypt = item => 'enc:v2:safe:' + Buffer.from(JSON.stringify(item)).toString('base64')
const decrypt = data => Buffer.from(data, 'base64').toString()

function source (t, { bookmarks = {}, profiles = {}, groups = {}, config = {}, decode = decrypt }) {
  const dataDir = tempDir()
  t.after(() => fs.rmSync(dataDir, { recursive: true, force: true }))
  const dir = path.join(dataDir, 'users', 'default_user')
  fs.mkdirSync(dir, { recursive: true })
  const fill = (file, tables) => {
    const db = new DatabaseSync(path.join(dir, file))
    for (const [table, [rows, encode]] of Object.entries(tables)) {
      db.exec(`CREATE TABLE ${table} (_id TEXT PRIMARY KEY, data TEXT)`)
      for (const [id, item] of Object.entries(rows)) {
        db.prepare(`INSERT INTO ${table} VALUES (?, ?)`).run(id, encode(item))
      }
    }
    db.close()
  }
  fill('electerm.db', {
    bookmarks: [bookmarks, encrypt], profiles: [profiles, encrypt], bookmarkGroups: [groups, JSON.stringify]
  })
  fill('electerm_data.db', { data: [{ userConfig: config }, encrypt] })
  return new BookmarkSource({ dataDir, decrypt: decode })
}

test('список серверов: только SSH и без секретов', t => {
  const hosts = source(t, {
    bookmarks: {
      a: { title: 'Prod', host: 'prod.test', port: 2222, username: 'root', password: 'secret', privateKey: 'KEY' },
      b: { type: 'ssh', host: 'bare.test' },
      c: { type: 'rdp', title: 'Win', host: 'win.test' },
      d: { type: 'local', title: 'Shell' }
    },
    groups: { g: { title: 'Work', bookmarkIds: ['a'] } }
  }).listHosts()
  assert.deepEqual(hosts, [
    { id: 'b', title: 'bare.test', host: 'bare.test', port: 22, group: '' },
    { id: 'a', title: 'Prod', host: 'prod.test', port: 2222, group: 'Work' }
  ])
})

test('цепочка: порядок хопов в новом и старом формате', t => {
  const hop = { host: 'jump.test', port: 22, username: 'j', password: 'p' }
  const bookmark = { type: 'ssh', host: 'target.test', username: 'u', connectionHoppings: [hop] }
  const src = source(t, { bookmarks: { a: { ...bookmark, hasHopping: true }, b: bookmark } })
  assert.deepEqual(src.resolveChain('a').map(item => item.host), ['jump.test', 'target.test'])
  assert.deepEqual(src.resolveChain('b').map(item => item.host), ['target.test', 'jump.test'])
})

test('профиль заменяет доступы закладки, замаскированный пароль раскрывается', t => {
  const masked = [...'pass'].map((c, i) => String.fromCharCode(c.charCodeAt(0) + i + 1)).join('')
  const src = source(t, {
    bookmarks: {
      a: { type: 'ssh', host: 'h.test', username: 'old', password: 'old', authType: 'profiles', profile: 'p' },
      b: { type: 'ssh', host: 'h.test', username: 'u', password: masked, passwordEncrypted: true, authType: 'password' },
      c: { type: 'ssh', host: 'h.test', authType: 'profiles', profile: 'gone' }
    },
    profiles: { p: { username: 'deploy', privateKeyPath: '~/.ssh/deploy' } }
  })
  const [endpoint] = src.resolveChain('a')
  assert.equal(endpoint.username, 'deploy')
  assert.equal(endpoint.privateKeyPath, '~/.ssh/deploy')
  assert.equal(endpoint.password, undefined)
  assert.equal(src.resolveChain('b')[0].password, 'pass')
  assert.throws(() => src.resolveChain('c'), { code: 'no-profile' })
  assert.throws(() => src.resolveChain('none'), { code: 'no-bookmark' })
})

test('неподдерживаемое отклоняется, а не обходится', t => {
  const base = { type: 'ssh', host: 'h.test', username: 'u' }
  const src = source(t, {
    bookmarks: {
      proxy: { ...base, proxy: 'socks5://127.0.0.1:1' },
      command: { ...base, proxyCommand: 'nc' },
      mfa: { ...base, isMFA: true },
      cert: { ...base, certificatePath: '/cert' }
    }
  })
  assert.throws(() => src.resolveChain('proxy'), { code: 'unsupported-proxy' })
  assert.throws(() => src.resolveChain('command'), { code: 'unsupported-proxy-command' })
  assert.throws(() => src.resolveChain('mfa'), { code: 'unsupported-mfa' })
  assert.throws(() => src.resolveChain('cert'), { code: 'unsupported-certificate' })
  const global = source(t, { bookmarks: { a: base }, config: { enableGlobalProxy: true, proxy: 'http://p' } })
  assert.throws(() => global.resolveChain('a'), { code: 'unsupported-proxy' })
})

test('база: нет файла или не расшифровать', t => {
  assert.throws(() => new BookmarkSource({ dataDir: '/nonexistent', decrypt }).listHosts(), { code: 'bookmarks-missing' })
  const src = source(t, { bookmarks: { a: { host: 'h' } }, decode () { throw new Error('denied') } })
  assert.throws(() => src.listHosts(), { code: 'bookmarks-unreadable' })
})

test('правила: проверка, сохранение и повреждённый файл', t => {
  const dir = tempDir()
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }))
  const file = path.join(dir, 'rules.json')
  const store = new RuleStore(file)
  const input = { type: 'local', hostId: 'a', bindPort: '6443', destHost: ' 10.0.4.1 ', destPort: 6443, password: 'x' }
  const rule = store.save(input)
  assert.equal(rule.bindPort, 6443)
  assert.equal(rule.bindHost, '127.0.0.1')
  assert.equal(rule.destHost, '10.0.4.1')
  assert.equal(rule.password, undefined)
  assert.deepEqual(new RuleStore(file).list(), [rule])
  assert.throws(() => store.save({ ...input, bindPort: 70000 }), { code: 'invalid-port' })
  assert.throws(() => store.save({ ...input, destHost: '' }), { code: 'invalid-host' })
  assert.throws(() => store.save({ ...input, hostId: '' }), { code: 'no-host' })
  assert.equal(store.save({ type: 'dynamic', hostId: 'a', bindPort: 1080, destPort: 5 }).destPort, undefined)

  fs.writeFileSync(file, '{oops')
  assert.deepEqual(new RuleStore(file).list(), [])
  assert.ok(fs.readdirSync(dir).some(name => name.includes('.broken-')))
})
