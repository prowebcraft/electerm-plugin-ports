'use strict'

const test = require('node:test')
const assert = require('node:assert/strict')
const fs = require('fs')
const net = require('net')
const path = require('path')
const { echoServer, endpoint, freePort, newKey, request, setup, sshServer, trust } = require('./helpers')

async function world (t, options) {
  const server = await sshServer(options)
  const target = await echoServer('target:')
  t.after(() => { server.close(); target.close() })
  const chains = { main: [endpoint(server)] }
  const context = setup(t, chains)
  trust(context.knownHostsPath, server.port, server.hostKey)
  return { server, target, chains, ...context }
}

const local = async (target, extra) => ({
  type: 'local', hostId: 'main', bindPort: await freePort(), destHost: '127.0.0.1', destPort: target.port, ...extra
})

function socksRequest (port, targetPort, text) {
  return new Promise((resolve, reject) => {
    const socket = net.connect(port, '127.0.0.1', () => socket.write(Buffer.from([5, 1, 0])))
    let step = 0
    let answer = ''
    socket.on('error', reject)
    socket.on('close', () => resolve(answer))
    socket.on('data', data => {
      if (step++ === 0) {
        const name = Buffer.from('localhost')
        const tail = Buffer.alloc(2)
        tail.writeUInt16BE(targetPort)
        socket.write(Buffer.concat([Buffer.from([5, 1, 0, 3, name.length]), name, tail]))
      } else if (step === 2) {
        if (data[1] !== 0) return socket.destroy(new Error('SOCKS refused ' + data[1]))
        socket.write(text)
      } else answer += data
    })
  })
}

test('local: трафик идёт через SSH, после остановки порт свободен', async t => {
  const { manager, target, reach, server } = await world(t)
  const rule = await manager.save(await local(target))
  manager.start(rule.id)
  await reach(rule.id, 'running')
  assert.equal(await request(rule.bindPort), 'target:ping')
  assert.equal(server.stats.forwarded, 1)
  await manager.stop(rule.id)
  await assert.rejects(request(rule.bindPort), { code: 'ECONNREFUSED' })
})

test('remote: сервер слушает порт, в том числе когда сообщает другой адрес', async t => {
  const { manager, target, reach } = await world(t, { reportIP: '127.0.0.1' })
  for (const bindHost of ['127.0.0.1', '0.0.0.0', 'localhost']) {
    const rule = await manager.save({ ...await local(target), type: 'remote', bindHost })
    manager.start(rule.id)
    await reach(rule.id, 'running')
    assert.equal(await request(rule.bindPort), 'target:ping', bindHost)
    await manager.stop(rule.id)
    await assert.rejects(request(rule.bindPort), { code: 'ECONNREFUSED' })
  }
})

test('dynamic: SOCKS5 с именем хоста, которое разрешает сервер', async t => {
  const { manager, target, reach, server } = await world(t)
  const rule = await manager.save({ type: 'dynamic', hostId: 'main', bindPort: await freePort() })
  manager.start(rule.id)
  await reach(rule.id, 'running')
  assert.equal(await socksRequest(rule.bindPort, target.port, 'hi'), 'target:hi')
  assert.equal(server.stats.forwarded, 1)
})

test('jump-хост: соединение с сервером идёт через промежуточный', async t => {
  const { manager, target, reach, server, chains, knownHostsPath } = await world(t)
  const jump = await sshServer({ password: 'jump' })
  t.after(() => jump.close())
  trust(knownHostsPath, jump.port, jump.hostKey)
  chains.main = [endpoint(jump, { password: 'jump' }), endpoint(server)]
  const rule = await manager.save(await local(target))
  manager.start(rule.id)
  await reach(rule.id, 'running')
  assert.equal(await request(rule.bindPort), 'target:ping')
  assert.equal(jump.stats.forwarded, 1)
  jump.drop()
  await reach(rule.id, 'reconnecting')
  await reach(rule.id, 'running')
  assert.equal(await request(rule.bindPort), 'target:ping')
})

test('вход по ключу: passphrase спрашивается один раз и только в память', async t => {
  const key = newKey({ passphrase: 'phrase', cipher: 'aes256-ctr', rounds: 4 })
  const { manager, target, reach, state, chains, server, dir } = await world(t, { password: null, publicKey: key.public })
  const file = path.join(dir, 'key')
  fs.writeFileSync(file, key.private)
  chains.main = [endpoint(server, { password: undefined, privateKeyPath: file })]
  const rule = await manager.save(await local(target))
  manager.start(rule.id)
  let { prompt } = await reach(rule.id, 'needs-input')
  assert.equal(prompt.kind, 'passphrase')
  manager.answer(rule.id, prompt.id, 'wrong')
  prompt = (await reach(rule.id, 'needs-input')).prompt
  assert.equal(prompt.retry, true)
  manager.answer(rule.id, prompt.id, 'phrase')
  await reach(rule.id, 'running')
  await manager.stop(rule.id)
  manager.start(rule.id)
  await reach(rule.id, 'running')
  assert.equal(state(rule.id).prompt, null)
  assert.ok(!fs.readFileSync(path.join(dir, 'rules.json'), 'utf8').includes('phrase'))
})

test('пароль не сохранён: спрашивается, неверный можно ввести заново', async t => {
  const { manager, target, reach, chains, server } = await world(t)
  chains.main = [endpoint(server, { password: undefined })]
  const rule = await manager.save(await local(target))
  manager.start(rule.id)
  const first = (await reach(rule.id, 'needs-input')).prompt
  assert.deepEqual([first.kind, first.retry], ['password', false])
  manager.answer(rule.id, first.id, 'wrong')
  await reach(rule.id, 'connecting')
  const second = (await reach(rule.id, 'needs-input')).prompt
  assert.equal(second.retry, true)
  assert.throws(() => manager.answer(rule.id, first.id, 'secret'), { code: 'no-prompt' })
  manager.answer(rule.id, second.id, 'secret')
  await reach(rule.id, 'running')
})

test('неверный сохранённый пароль: ошибка без повторов', async t => {
  const { manager, target, reach, chains, server } = await world(t)
  chains.main = [endpoint(server, { password: 'old' })]
  const rule = await manager.save(await local(target))
  manager.start(rule.id)
  assert.equal((await reach(rule.id, 'error')).error.code, 'auth')
  await new Promise(resolve => setTimeout(resolve, 150))
  assert.equal(manager.state()[0].status, 'error')
})

test('обрыв: туннель поднимается сам', async t => {
  const { manager, target, reach, server } = await world(t)
  const rule = await manager.save(await local(target))
  manager.start(rule.id)
  await reach(rule.id, 'running')
  server.drop()
  await reach(rule.id, 'reconnecting')
  await reach(rule.id, 'running')
  assert.equal(server.stats.logins, 2)
  assert.equal(await request(rule.bindPort), 'target:ping')
})

test('remote после обрыва ждёт, пока сервер освободит порт', async t => {
  let refuse = false
  const { manager, target, reach, server, state } = await world(t, { refuseBind: () => refuse })
  const rule = await manager.save({ ...await local(target), type: 'remote' })
  manager.start(rule.id)
  await reach(rule.id, 'running')
  refuse = true
  server.drop()
  await reach(rule.id, 'reconnecting')
  await new Promise(resolve => setTimeout(resolve, 100))
  assert.notEqual(state(rule.id).status, 'error')
  refuse = false
  await reach(rule.id, 'running')
  await manager.stop(rule.id)
  refuse = true
  manager.start(rule.id)
  assert.equal((await reach(rule.id, 'error')).error.code, 'remote-bind')
})

test('занятый локальный порт: понятная ошибка', async t => {
  const { manager, target, reach } = await world(t)
  const rule = await manager.save(await local(target, { bindPort: target.port }))
  manager.start(rule.id)
  assert.equal((await reach(rule.id, 'error')).error.code, 'port-in-use')
})

test('ключ сервера: неизвестный подтверждается, изменившийся отклоняется', async t => {
  const { manager, target, reach, knownHostsPath, server } = await world(t)
  fs.writeFileSync(knownHostsPath, '')
  const rule = await manager.save(await local(target))
  manager.start(rule.id)
  let { prompt } = await reach(rule.id, 'needs-input')
  assert.equal(prompt.kind, 'host-key')
  assert.match(prompt.fingerprint, /^SHA256:[\w+/]{43}$/)
  manager.answer(rule.id, prompt.id, null)
  assert.equal((await reach(rule.id, 'error')).error.code, 'cancelled')
  assert.equal(server.stats.logins, 0)
  assert.equal(fs.readFileSync(knownHostsPath, 'utf8'), '')

  manager.start(rule.id)
  prompt = (await reach(rule.id, 'needs-input')).prompt
  manager.answer(rule.id, prompt.id, true)
  await reach(rule.id, 'running')
  await manager.stop(rule.id)

  fs.writeFileSync(knownHostsPath, '')
  trust(knownHostsPath, server.port, newKey().private)
  manager.start(rule.id)
  assert.equal((await reach(rule.id, 'error')).error.code, 'host-key-changed')
  assert.equal(server.stats.logins, 1)
})

test('правка работающего правила перезапускает его, удаление останавливает', async t => {
  const { manager, target, reach } = await world(t)
  const rule = await manager.save(await local(target))
  manager.start(rule.id)
  await reach(rule.id, 'running')
  const next = await manager.save({ ...rule, bindPort: await freePort() })
  await reach(rule.id, 'running')
  await assert.rejects(request(rule.bindPort))
  assert.equal(await request(next.bindPort), 'target:ping')
  await manager.remove(rule.id)
  await assert.rejects(request(next.bindPort))
  assert.deepEqual(manager.state(), [])
})

test('остановка во время подключения и ожидания ответа не зависает', async t => {
  const { manager, target, reach, chains, server } = await world(t)
  const silent = net.createServer(() => {})
  await new Promise(resolve => silent.listen(0, '127.0.0.1', resolve))
  t.after(() => silent.close())
  chains.silent = [endpoint({ port: silent.address().port })]
  chains.ask = [endpoint(server, { password: undefined })]
  for (const [hostId, status] of [['silent', 'connecting'], ['ask', 'needs-input']]) {
    const rule = await manager.save(await local(target, { hostId }))
    manager.start(rule.id)
    await reach(rule.id, status)
    await new Promise(resolve => setTimeout(resolve, 30))
    const before = Date.now()
    await manager.stop(rule.id)
    assert.ok(Date.now() - before < 500)
    assert.equal(manager.state().find(r => r.id === rule.id).status, 'stopped')
  }
})

test('автозапуск поднимает только отмеченные правила', async t => {
  const { manager, target, reach, state } = await world(t)
  const on = await manager.save(await local(target, { autoStart: true }))
  const off = await manager.save(await local(target))
  await manager.close()
  assert.throws(() => manager.start(on.id), { code: 'widget-stopped' })
  manager.open()
  await reach(on.id, 'running')
  assert.equal(state(off.id).status, 'stopped')
})

test('недоступное назначение не роняет туннель и видно как предупреждение', async t => {
  const { manager, reach, state } = await world(t)
  const rule = await manager.save(await local({ port: await freePort() }))
  manager.start(rule.id)
  await reach(rule.id, 'running')
  await request(rule.bindPort).catch(() => {})
  assert.equal(state(rule.id).status, 'running')
  assert.ok(state(rule.id).warning)
})

test('ssh-agent: выбранный ключ берётся из агента', { skip: process.platform === 'win32' }, async t => {
  const { spawnSync, spawn } = require('child_process')
  const key = newKey()
  const { manager, target, reach, chains, server, dir } = await world(t, { password: null, publicKey: key.public })
  const socket = path.join(dir, 'agent')
  const agent = spawn('ssh-agent', ['-D', '-a', socket], { stdio: 'ignore' })
  t.after(() => agent.kill())
  while (!fs.existsSync(socket)) await new Promise(resolve => setTimeout(resolve, 10))
  const file = path.join(dir, 'key')
  fs.writeFileSync(file, key.private, { mode: 0o600 })
  fs.writeFileSync(file + '.pub', key.public)
  const added = spawnSync('ssh-add', [file], { env: { ...process.env, SSH_AUTH_SOCK: socket } })
  assert.equal(added.status, 0, String(added.stderr))
  // В файле больше нет пригодного ключа: войти можно только через агента.
  fs.writeFileSync(file, 'broken')
  for (const extra of [{}, { privateKeyPath: file }]) {
    chains.main = [endpoint(server, { password: undefined, useSshAgent: true, sshAgent: socket, ...extra })]
    const rule = await manager.save(await local(target))
    manager.start(rule.id)
    await reach(rule.id, 'running')
    assert.equal(await request(rule.bindPort), 'target:ping')
  }
})

test('один ответ подходит всем правилам, задавшим тот же вопрос', async t => {
  const { manager, target, reach, chains, server, knownHostsPath } = await world(t)
  fs.writeFileSync(knownHostsPath, '')
  chains.main = [endpoint(server, { password: undefined })]
  const rules = []
  for (let i = 0; i < 3; i++) rules.push(await manager.save(await local(target)))
  for (const rule of rules) manager.start(rule.id)
  for (const [kind, value] of [['host-key', true], ['password', 'secret']]) {
    for (const rule of rules) {
      while ((await reach(rule.id, 'needs-input')).prompt.kind !== kind) await new Promise(resolve => setTimeout(resolve, 5))
    }
    manager.answer(rules[0].id, (await reach(rules[0].id, 'needs-input')).prompt.id, value)
  }
  for (const rule of rules) await reach(rule.id, 'running')
})
