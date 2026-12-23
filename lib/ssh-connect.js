'use strict'

const { Client } = require('@electerm/ssh2')
const constants = require('@electerm/ssh2/lib/protocol/constants.js')
const { TunnelError } = require('./errors')
const { authMethods, passwordId } = require('./ssh-auth')
const { appendKnownHost, checkKnownHosts, formatSha256Fingerprint } = require('./known-hosts')

const SUPPORTED = {
  kex: constants.SUPPORTED_KEX,
  serverHostKey: constants.SUPPORTED_SERVER_HOST_KEY,
  cipher: constants.SUPPORTED_CIPHER,
  hmac: constants.SUPPORTED_MAC,
  compress: constants.SUPPORTED_COMPRESSION
}

// В Electron вместо OpenSSL стоит BoringSSL: эти обмены ключами там падают или
// надолго блокируют процесс. Без них старый сервер согласует group14.
const BROKEN_IN_ELECTRON = /group-exchange|group1-|group1[678]-/
const DEFAULT_KEX = process.versions.electron
  ? constants.DEFAULT_KEX.filter(name => !BROKEN_IN_ELECTRON.test(name)).concat('diffie-hellman-group14-sha1')
  : constants.DEFAULT_KEX

function algorithms (preferences = {}) {
  const result = { kex: DEFAULT_KEX }
  for (const [kind, supported] of Object.entries(SUPPORTED)) {
    const wanted = preferences[kind]
    if (!Array.isArray(wanted) || !wanted.length) continue
    const usable = wanted.filter(name => supported.includes(name))
    if (!usable.length) {
      throw new TunnelError('algorithms', `No supported ${kind} algorithm in the bookmark`)
    }
    result[kind] = usable
  }
  return result
}

function openSocket (upstream, { host, port }) {
  return new Promise((resolve, reject) => {
    upstream.forwardOut('127.0.0.1', 0, host, port, (err, stream) => err ? reject(err) : resolve(stream))
  })
}

// Одна попытка войти на один хост.
async function login (endpoint, upstream, context) {
  const { signal, knownHostsPath, readyTimeout = 20000, keepaliveInterval = 15000 } = context
  const { methods, hasPassword } = await authMethods(endpoint, context)
  signal.throwIfAborted()
  const sock = upstream ? await openSocket(upstream, endpoint) : undefined
  const { host, port, username } = endpoint
  const conn = new Client()
  const label = `${host}:${port}`

  return new Promise((resolve, reject) => {
    let reason
    let partial = false
    let offered = []
    let next = 0

    const onAbort = () => fail(signal.reason)
    function fail (err) {
      signal.removeEventListener('abort', onAbort)
      reject(reason || err)
      conn.destroy()
    }
    signal.addEventListener('abort', onAbort, { once: true })
    if (signal.aborted) return onAbort()

    conn.on('error', err => {
      // После ошибки агента ssh2 сам переходит к следующему способу входа.
      if (err.level === 'agent') return
      if (err.level === 'client-authentication') {
        if (partial) {
          return fail(new TunnelError('unsupported-mfa', `${label} requires another login step`, { params: { host } }))
        }
        const canAsk = !hasPassword && (!offered.length ||
          offered.includes('password') || offered.includes('keyboard-interactive'))
        const denied = new TunnelError('auth', `Login to ${label} was rejected`, { params: { host } })
        denied.canAskPassword = canAsk
        return fail(denied)
      }
      fail(err)
    })
    conn.once('close', () => fail(new Error(`Connection to ${label} closed`)))
    conn.once('ready', () => {
      signal.removeEventListener('abort', onAbort)
      resolve(conn)
    })

    conn.connect({
      ...(sock ? { sock } : { host, port }),
      username,
      readyTimeout,
      keepaliveInterval,
      keepaliveCountMax: 3,
      algorithms: algorithms(endpoint.algorithms),
      hostVerifier (hostKey, verify) {
        checkKnownHosts({ host, port, hostKey, knownHostsPath }).then(({ status, meta, entries }) => {
          if (status === 'match') return verify(true)
          const params = { host: label, keyType: meta.keyType, fingerprint: formatSha256Fingerprint(meta.sha256) }
          if (status === 'not-found') {
            reason = new TunnelError('unknown-host-key', `Unknown host key of ${label}`, { params })
            reason.hostKey = hostKey
            reason.otherKeyKnown = entries.length > 0
          } else {
            reason = new TunnelError('host-key-changed', `Host key of ${label} does not match known_hosts`, { params })
          }
          verify(false)
        }).catch(err => {
          reason = new TunnelError('known-hosts', `Cannot check known_hosts: ${err.message}`)
          verify(false)
        })
      },
      authHandler (allowed, partialSuccess, callback) {
        if (partialSuccess) partial = true
        if (allowed && allowed.length) offered = allowed
        while (next < methods.length) {
          const method = methods[next++]
          const kind = method.type === 'agent' ? 'publickey' : method.type
          if (kind === 'none' || !offered.length || offered.includes(kind)) return method
        }
        return false
      }
    })
  })
}

// Вопросы пользователю задаются между попытками: пока он отвечает, открытого
// и не вошедшего соединения нет, поэтому таймауты сервера не мешают.
async function loginWithPrompts (endpoint, upstream, context) {
  const { ask, secrets, knownHostsPath } = context
  const { host, port, username } = endpoint
  if (!username) throw new TunnelError('no-username', `No username for ${host}`, { params: { host } })
  const secretId = passwordId(endpoint)
  let asked = false
  while (true) {
    try {
      return await login(endpoint, upstream, context)
    } catch (err) {
      if (err.code === 'unknown-host-key') {
        const trusted = await ask({ kind: 'host-key', ...err.params, otherKeyKnown: err.otherKeyKnown })
        if (trusted !== true) throw new TunnelError('host-key-rejected', 'Host key was not accepted')
        // Пока ждали ответа, запись могло добавить соседнее правило или ssh.
        const { status } = await checkKnownHosts({ host, port, hostKey: err.hostKey, knownHostsPath })
        if (status === 'not-found') await appendKnownHost({ host, port, hostKey: err.hostKey, knownHostsPath })
        continue
      }
      if (err.code !== 'auth') throw err
      const wrongAnswer = !endpoint.password && secrets.delete(secretId)
      if (!err.canAskPassword && !wrongAnswer) throw err
      const password = await ask({ kind: 'password', target: `${username}@${host}`, retry: asked })
      asked = true
      secrets.set(secretId, password)
    }
  }
}

/**
 * Подключиться по цепочке хостов.
 * @returns {{conn: Client, close: Function}} conn — соединение с последним хостом
 */
async function connectChain (chain, context) {
  const conns = []
  const close = () => {
    for (const conn of [...conns].reverse()) {
      conn.end()
      // end() ждёт ответа сервера; после обрыва сети его не будет.
      setTimeout(() => conn.destroy(), 1000).unref()
    }
  }
  try {
    for (const endpoint of chain) {
      const conn = await loginWithPrompts(endpoint, conns[conns.length - 1], context)
      conn.on('error', () => {}) // за ошибкой всегда следует close
      conns.push(conn)
      if (conns.length > 1) {
        const upstream = conns[conns.length - 2]
        upstream.once('close', () => conn.destroy())
      }
    }
    context.signal.throwIfAborted()
    return { conn: conns[conns.length - 1], close }
  } catch (err) {
    close()
    throw err
  }
}

module.exports = { connectChain }
