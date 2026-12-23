'use strict'

/**
 * Чтение SSH-закладок electerm.
 *
 * Публичного API для закладок у виджетов нет, поэтому здесь собрано всё, что
 * зависит от внутреннего формата electerm (src/app/lib/sqlite.js,
 * client/common/ssh-auth-fields.js, server/session-ssh/hops.js).
 * База открывается только на чтение.
 */

const fs = require('fs')
const path = require('path')
const { TunnelError } = require('./errors')

const ENC_PREFIX = 'enc:'
const SAFE_PREFIX = 'v2:safe:'

const CREDENTIALS = [
  'password', 'privateKey', 'privateKeyPath', 'passphrase', 'certificate',
  'certificatePath', 'agentIdentity', 'identityFiles', 'identitiesOnly'
]
const ENDPOINT = ['host', 'port', 'username', ...CREDENTIALS]
const ALGORITHMS = ['kex', 'hmac', 'serverHostKey', 'cipher', 'compress']

// Обратимая маскировка пароля в старых закладках (client/common/pass-enc.js)
function unmask (value) {
  return value.split('').map((char, i) =>
    String.fromCharCode((char.charCodeAt(0) - i - 1 + 65536) % 65536)
  ).join('')
}

function withPlainPassword (item) {
  if (!item.passwordEncrypted || !item.password) return item
  const { passwordEncrypted, ...rest } = item
  return { ...rest, password: unmask(item.password) }
}

function usesProfile (item) {
  return item.authType === 'profiles' || (!item.type && !item.authType && item.profile)
}

function applyProfile (item, profiles) {
  if (!usesProfile(item)) return item
  const profile = profiles.find(({ id }) => id === item.profile)
  if (!profile) {
    throw new TunnelError('no-profile', 'The electerm profile of this bookmark no longer exists')
  }
  const result = { ...item }
  for (const field of CREDENTIALS) {
    delete result[field]
    if (profile[field] !== undefined) result[field] = profile[field]
  }
  if (profile.username) result.username = profile.username
  return result
}

function pick (source, fields) {
  const result = {}
  for (const field of fields) {
    if (source[field] !== undefined) result[field] = source[field]
  }
  return result
}

// Порядок подключения. При hasHopping закладка — конечная точка, в старом
// формате она первая, а последний хоп и есть целевой сервер.
function buildChain (bookmark) {
  const hops = (Array.isArray(bookmark.connectionHoppings) ? bookmark.connectionHoppings : [])
    .filter(hop => hop && typeof hop === 'object' && hop.host)
  if (!hops.length) return [bookmark]
  return bookmark.hasHopping ? [...hops, bookmark] : [bookmark, ...hops]
}

function assertSupported (bookmark, chain, config) {
  if (bookmark.proxy || (config.enableGlobalProxy && config.proxy)) {
    throw new TunnelError('unsupported-proxy', 'Proxies are not supported')
  }
  if (bookmark.proxyCommand) {
    throw new TunnelError('unsupported-proxy-command', 'ProxyCommand is not supported')
  }
  if (bookmark.isMFA) throw new TunnelError('unsupported-mfa', 'Two-factor login is not supported')
  if (chain.some(item => item.certificate || item.certificatePath)) {
    throw new TunnelError('unsupported-certificate', 'SSH certificates are not supported')
  }
}

class BookmarkSource {
  constructor ({ dataDir, decrypt }) {
    this.dir = path.join(dataDir, 'users', 'default_user')
    this.decrypt = decrypt
  }

  parse (stored) {
    let json = stored || '{}'
    if (json.startsWith(ENC_PREFIX)) {
      json = json.slice(ENC_PREFIX.length)
      if (json.startsWith(SAFE_PREFIX)) json = this.decrypt(json.slice(SAFE_PREFIX.length))
    }
    return JSON.parse(json)
  }

  read (file, table, id) {
    const target = path.join(this.dir, file)
    if (!fs.existsSync(target)) {
      throw new TunnelError('bookmarks-missing', `electerm database not found: ${target}`)
    }
    let db
    let rows
    try {
      const { DatabaseSync } = require('node:sqlite')
      db = new DatabaseSync(target, { readOnly: true })
      rows = id
        ? db.prepare(`SELECT _id, data FROM \`${table}\` WHERE _id = ?`).all(id)
        : db.prepare(`SELECT _id, data FROM \`${table}\``).all()
    } catch (err) {
      throw new TunnelError('bookmarks-unreadable', `Cannot read ${table}: ${err.message}`)
    } finally {
      if (db) db.close()
    }
    const items = []
    for (const row of rows) {
      try {
        items.push({ ...this.parse(row.data), id: row._id })
      } catch { /* проверяется ниже: одна битая запись не мешает остальным */ }
    }
    if (rows.length && !items.length) {
      throw new TunnelError('bookmarks-unreadable', `Cannot decode ${table}: unknown format or keychain access denied`)
    }
    return items
  }

  // Наружу, в интерфейс, уходят только эти поля: без логинов и секретов.
  listHosts () {
    const groups = new Map()
    for (const group of this.read('electerm.db', 'bookmarkGroups')) {
      for (const id of group.bookmarkIds || []) groups.set(id, group.title || '')
    }
    return this.read('electerm.db', 'bookmarks')
      .filter(item => (!item.type || item.type === 'ssh') && item.host)
      .map(item => ({
        id: item.id,
        title: item.title || item.host,
        host: item.host,
        port: Number(item.port) || 22,
        group: groups.get(item.id) || ''
      }))
      .sort((a, b) => a.title.localeCompare(b.title))
  }

  config () {
    return this.read('electerm_data.db', 'data', 'userConfig')[0] || {}
  }

  resolveChain (bookmarkId) {
    const bookmark = this.read('electerm.db', 'bookmarks', bookmarkId)[0]
    if (!bookmark) throw new TunnelError('no-bookmark', 'The SSH bookmark no longer exists')
    const parts = buildChain(bookmark)
    const profiles = parts.some(usesProfile)
      ? this.read('electerm.db', 'profiles').map(withPlainPassword)
      : []
    const chain = parts.map(part => applyProfile(withPlainPassword(part), profiles))
    assertSupported(bookmark, chain, this.config())
    return chain.map(item => ({
      ...pick(item, ENDPOINT),
      port: Number(item.port) || 22,
      useSshAgent: item.useSshAgent ?? bookmark.useSshAgent,
      sshAgent: item.sshAgent ?? bookmark.sshAgent,
      algorithms: pick(bookmark, ALGORITHMS)
    }))
  }
}

module.exports = { BookmarkSource }
