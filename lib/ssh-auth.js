'use strict'

const fs = require('fs')
const os = require('os')
const path = require('path')
const { createHash } = require('crypto')
const { BaseAgent, createAgent, utils } = require('@electerm/ssh2')
const { TunnelError } = require('./errors')

const DEFAULT_KEYS = ['id_ed25519', 'id_ecdsa', 'id_rsa'].map(name => '~/.ssh/' + name)

function expandPath (file) {
  return /^~(?:$|[/\\])/.test(file) ? path.join(os.homedir(), file.slice(1)) : file
}

function fingerprint (key) {
  return 'SHA256:' + createHash('sha256').update(key.getPublicSSH()).digest('base64').replace(/=+$/, '')
}

function parseKey (data, passphrase) {
  let key
  try {
    key = utils.parseKey(data, passphrase)
  } catch (err) {
    return err
  }
  return Array.isArray(key) ? key[0] : key
}

function agentSocket ({ useSshAgent, sshAgent }) {
  if (useSshAgent === false || sshAgent === 'none') return undefined
  if (!sshAgent || sshAgent === 'SSH_AUTH_SOCK') return process.env.SSH_AUTH_SOCK
  const variable = /^\$(?:\{(\w+)\}|(\w+))$/.exec(sshAgent)
  return variable ? process.env[variable[1] || variable[2]] : expandPath(sshAgent)
}

// Сервер обычно отклоняет вход после нескольких лишних ключей, поэтому
// выбранный в закладке ключ предлагается один, без остального содержимого агента.
class FilteredAgent extends BaseAgent {
  constructor (agent, wanted) {
    super()
    this.agent = agent
    this.wanted = wanted
  }

  getIdentities (callback) {
    this.agent.getIdentities((err, keys) => {
      if (err) return callback(err)
      callback(null, keys.filter(key => fingerprint(key) === this.wanted))
    })
  }

  sign (...args) {
    this.agent.sign(...args)
  }
}

function agentHas (agent, wanted) {
  if (!agent || !wanted) return Promise.resolve(false)
  return new Promise(resolve => {
    agent.getIdentities((err, keys) => {
      resolve(!err && keys.some(key => fingerprint(key) === wanted))
    })
  })
}

function identityFingerprint (value) {
  const identity = value.trim()
  if (/^SHA256:[A-Za-z0-9+/]{43}$/.test(identity)) return identity
  const key = parseKey(identity)
  if (key instanceof Error) throw new TunnelError('bad-key', 'Invalid SSH agent identity')
  return fingerprint(key)
}

function publicFingerprint (file) {
  try {
    const key = parseKey(fs.readFileSync(file.endsWith('.pub') ? file : file + '.pub'))
    return key instanceof Error ? undefined : fingerprint(key)
  } catch {
    return undefined
  }
}

function configuredKeys (endpoint) {
  if (endpoint.privateKey) {
    const id = createHash('sha256').update(endpoint.privateKey).digest('hex')
    return [{ id, name: '', data: endpoint.privateKey }]
  }
  const files = [endpoint.privateKeyPath, ...(endpoint.identityFiles || [])]
    .filter(file => typeof file === 'string' && file.trim() && file !== 'none')
    .map(file => expandPath(file.trim()))
  return [...new Set(files)].map(file => ({ id: file, name: file, file }))
}

/**
 * Способы входа для одного хоста, в порядке попыток.
 * Passphrase запрашивается до подключения, чтобы сервер не закрыл соединение,
 * пока пользователь её вводит.
 */
async function authMethods (endpoint, { ask, secrets }) {
  const { username } = endpoint
  const socket = agentSocket(endpoint)
  const agent = socket ? createAgent(socket) : undefined
  const keys = configuredKeys(endpoint)
  const methods = [{ type: 'none', username }]

  if (endpoint.agentIdentity && agent) {
    methods.push({ type: 'agent', username, agent: new FilteredAgent(agent, identityFingerprint(endpoint.agentIdentity)) })
  }

  let unreadable
  for (const item of keys) {
    let data = item.data
    if (item.file) {
      const wanted = publicFingerprint(item.file)
      if (await agentHas(agent, wanted)) {
        methods.push({ type: 'agent', username, agent: new FilteredAgent(agent, wanted) })
        continue
      }
      if (item.file.endsWith('.pub')) continue
      try {
        data = fs.readFileSync(item.file)
      } catch (err) {
        unreadable = new TunnelError('key-unreadable', `Cannot read key ${item.file}: ${err.message}`, { params: { file: item.file } })
        continue
      }
    }
    const secretId = 'passphrase:' + item.id
    let passphrase = endpoint.passphrase || secrets.get(secretId)
    let key = parseKey(data, passphrase)
    while (key instanceof Error && /passphrase|encrypted/i.test(key.message)) {
      passphrase = await ask({
        kind: 'passphrase',
        target: item.name || endpoint.host,
        retry: passphrase !== undefined
      })
      key = parseKey(data, passphrase)
      if (!(key instanceof Error)) secrets.set(secretId, passphrase)
    }
    if (key instanceof Error) {
      throw new TunnelError('bad-key', `Cannot parse private key: ${key.message}`, { params: { file: item.name } })
    }
    methods.push({ type: 'publickey', username, key })
  }

  const password = endpoint.password || secrets.get(passwordId(endpoint))
  if (!keys.length && !endpoint.agentIdentity) {
    // Без явного ключа пароль идёт раньше агента: иначе ключи из агента могут
    // исчерпать число попыток входа.
    if (password) methods.push(...passwordMethods(username, password))
    if (agent) methods.push({ type: 'agent', username, agent })
    if (!password) {
      for (const file of DEFAULT_KEYS.map(expandPath)) {
        let key
        try {
          key = parseKey(fs.readFileSync(file))
        } catch {
          continue
        }
        if (!(key instanceof Error)) methods.push({ type: 'publickey', username, key })
      }
    }
  } else if (password) {
    methods.push(...passwordMethods(username, password))
  }
  if (unreadable && methods.length === 1) throw unreadable
  return { methods, hasPassword: !!password }
}

function passwordId ({ username, host, port }) {
  return `password:${username}@${host}:${port}`
}

function passwordMethods (username, password) {
  return [
    { type: 'password', username, password },
    {
      type: 'keyboard-interactive',
      username,
      prompt (name, instructions, lang, prompts, finish) {
        // Подставляем пароль только в единственный скрытый вопрос о пароле.
        // Код подтверждения сюда попасть не должен.
        const isPassword = prompts.length === 1 && !prompts[0].echo && /passw|парол/i.test(prompts[0].prompt)
        finish(isPassword ? [password] : prompts.map(() => ''))
      }
    }
  ]
}

module.exports = { authMethods, passwordId, expandPath }
