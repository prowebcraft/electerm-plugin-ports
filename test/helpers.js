'use strict'

const fs = require('fs')
const net = require('net')
const os = require('os')
const path = require('path')
const { Server, utils } = require('@electerm/ssh2')
const { RuleStore } = require('../lib/rules')
const { TunnelManager } = require('../lib/tunnel-manager')

const newKey = (options = {}) => utils.generateKeyPairSync('ed25519', options)

function listen (server, port = 0) {
  return new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(port, '127.0.0.1', () => resolve(server.address().port))
  })
}

async function freePort () {
  const server = net.createServer()
  const port = await listen(server)
  await new Promise(resolve => server.close(resolve))
  return port
}

// Отвечает тем же текстом с префиксом, чтобы было видно, кто ответил.
async function echoServer (prefix) {
  const server = net.createServer(socket => {
    socket.on('error', () => {})
    socket.on('data', data => socket.end(prefix + data))
  })
  return { port: await listen(server), close: () => server.close() }
}

// Настоящий SSH-сервер на localhost с поддержкой -L, -R и -D.
async function sshServer ({ password = 'secret', publicKey, port = 0, hostKey = newKey().private, reportIP, refuseBind = () => false } = {}) {
  const clients = new Set()
  const stats = { logins: 0, forwarded: 0 }
  const allowed = publicKey && utils.parseKey(publicKey)
  const server = new Server({ hostKeys: [hostKey] }, client => {
    clients.add(client)
    const listeners = new Map()
    client.on('error', () => {})
    client.on('close', () => {
      clients.delete(client)
      for (const listener of listeners.values()) listener.close()
    })
    client.on('authentication', ctx => {
      if (password && ctx.method === 'password' && ctx.password === password) return ctx.accept()
      if (allowed && ctx.method === 'publickey' && ctx.key.data.equals(allowed.getPublicSSH()) &&
        (!ctx.signature || allowed.verify(ctx.blob, ctx.signature, ctx.hashAlgo) === true)) return ctx.accept()
      ctx.reject([password && 'password', allowed && 'publickey'].filter(Boolean))
    })
    client.on('ready', () => { stats.logins++ })
    client.on('tcpip', (accept, reject, info) => {
      stats.forwarded++
      const target = net.connect(info.destPort, info.destIP)
      target.once('error', () => reject())
      target.once('connect', () => {
        const channel = accept()
        channel.on('error', () => {})
        channel.pipe(target).pipe(channel)
      })
    })
    client.on('request', (accept, reject, name, info) => {
      if (name === 'cancel-tcpip-forward') {
        const listener = listeners.get(info.bindPort)
        if (listener) listener.close()
        listeners.delete(info.bindPort)
        return accept && accept()
      }
      if (name !== 'tcpip-forward' || refuseBind()) return reject && reject()
      const listener = net.createServer(socket => {
        socket.on('error', () => {})
        client.forwardOut(reportIP || info.bindAddr, info.bindPort, socket.remoteAddress, socket.remotePort, (err, channel) => {
          if (err) return socket.destroy()
          channel.on('error', () => {})
          socket.pipe(channel).pipe(socket)
        })
      })
      listener.once('error', () => reject())
      listener.listen(info.bindPort, '127.0.0.1', () => {
        listeners.set(info.bindPort, listener)
        accept()
      })
    })
  })
  const actual = await listen(server, port)
  const drop = () => { for (const client of clients) client._sock.destroy() }
  return { port: actual, hostKey, stats, drop, close () { drop(); server.close() } }
}

function request (port, text = 'ping') {
  return new Promise((resolve, reject) => {
    let answer = ''
    const socket = net.connect(port, '127.0.0.1', () => socket.write(text))
    socket.setTimeout(3000, () => socket.destroy(new Error('timeout')))
    socket.on('data', data => { answer += data })
    socket.on('error', reject)
    socket.on('close', () => resolve(answer))
  })
}

async function until (check, message = 'condition') {
  const deadline = Date.now() + 5000
  while (Date.now() < deadline) {
    const result = check()
    if (result) return result
    await new Promise(resolve => setTimeout(resolve, 10))
  }
  throw new Error('Timed out: ' + message)
}

function trust (file, port, hostKey) {
  const key = utils.parseKey(hostKey)
  fs.appendFileSync(file, `[127.0.0.1]:${port} ${key.type} ${key.getPublicSSH().toString('base64')}\n`)
}

const tempDir = () => fs.mkdtempSync(path.join(os.tmpdir(), 'port-forwarding-'))

function setup (t, chains) {
  const dir = tempDir()
  const knownHostsPath = path.join(dir, 'known_hosts')
  const notices = []
  const manager = new TunnelManager({
    store: new RuleStore(path.join(dir, 'rules.json')),
    resolveChain: id => chains[id],
    notify: (rule, kind) => notices.push(kind),
    connectOptions: { knownHostsPath, readyTimeout: 3000 },
    retryMin: 30
  })
  manager.open()
  t.after(async () => {
    await manager.close()
    fs.rmSync(dir, { recursive: true, force: true })
  })
  const state = id => manager.state().find(rule => rule.id === id)
  const reach = (id, status) => until(() => state(id).status === status && state(id), `${status}, now ${JSON.stringify(state(id))}`)
  return { dir, manager, knownHostsPath, notices, state, reach }
}

const endpoint = (server, extra = {}) => ({
  host: '127.0.0.1', port: server.port, username: 'user', password: 'secret', useSshAgent: false, algorithms: {}, ...extra
})

module.exports = { echoServer, endpoint, freePort, newKey, request, setup, sshServer, tempDir, trust, until }
