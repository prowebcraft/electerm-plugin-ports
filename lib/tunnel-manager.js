'use strict'

const { TunnelError, describeError } = require('./errors')
const { connectChain } = require('./ssh-connect')
const { dynamicForward, forwardLocalToRemote, forwardRemoteToLocal } = require('./forward')

const RETRY_MIN = 1000
const RETRY_MAX = 30000

function openForward (rule, conn, onError) {
  if (rule.type === 'remote') {
    return forwardRemoteToLocal({
      conn,
      onError,
      sshTunnelRemoteHost: rule.bindHost,
      sshTunnelRemotePort: rule.bindPort,
      sshTunnelLocalHost: rule.destHost,
      sshTunnelLocalPort: rule.destPort
    })
  }
  const options = {
    conn,
    onError,
    sshTunnelLocalHost: rule.bindHost,
    sshTunnelLocalPort: rule.bindPort,
    sshTunnelRemoteHost: rule.destHost,
    sshTunnelRemotePort: rule.destPort
  }
  return rule.type === 'dynamic' ? dynamicForward(options) : forwardLocalToRemote(options)
}

function forwardError (err, rule, reconnecting) {
  const params = { host: rule.bindHost, port: rule.bindPort }
  const codes = {
    EADDRINUSE: 'port-in-use',
    EACCES: 'port-denied',
    EADDRNOTAVAIL: 'bind-address',
    ENOTFOUND: 'bind-address'
  }
  if (rule.type !== 'remote') {
    return codes[err.code] ? new TunnelError(codes[err.code], err.message, { params }) : err
  }
  if (/unable to bind/i.test(err.message)) {
    // После обрыва сервер ещё какое-то время держит порт за старой сессией.
    return new TunnelError('remote-bind', err.message, { params, fatal: !reconnecting })
  }
  return err
}

function wait (ms, signal) {
  return new Promise(resolve => {
    const done = () => {
      clearTimeout(timer)
      signal.removeEventListener('abort', done)
      resolve()
    }
    const timer = setTimeout(done, ms)
    signal.addEventListener('abort', done, { once: true })
  })
}

class TunnelManager {
  constructor ({ store, resolveChain, log = () => {}, notify = () => {}, connectOptions = {}, retryMin = RETRY_MIN }) {
    this.store = store
    this.resolveChain = resolveChain
    this.log = log
    this.notify = notify
    this.connectOptions = connectOptions
    this.retryMin = retryMin
    this.runs = new Map()
    // Введённые пароли: только в памяти и только до остановки виджета.
    this.secrets = new Map()
    this.active = false
    this.promptSeq = 0
  }

  state () {
    return this.store.list().map(rule => {
      const run = this.runs.get(rule.id)
      return {
        ...rule,
        status: run ? run.status : 'stopped',
        error: (run && run.error) || null,
        warning: (run && run.warning) || null,
        prompt: run && run.prompt ? run.prompt.view : null,
        retryAt: (run && run.retryAt) || 0
      }
    })
  }

  open () {
    this.active = true
    for (const rule of this.store.list()) {
      if (rule.autoStart) this.start(rule.id, { background: true })
    }
  }

  async close () {
    this.active = false
    await Promise.all([...this.runs.keys()].map(id => this.stop(id)))
    this.secrets.clear()
  }

  start (id, { background = false } = {}) {
    if (!this.active) throw new TunnelError('widget-stopped', 'The widget is stopped')
    const rule = this.store.get(id)
    const current = this.runs.get(id)
    if (current && !current.finished) return
    const run = {
      rule,
      background,
      controller: new AbortController(),
      status: 'connecting',
      wasRunning: false,
      finished: false
    }
    this.runs.set(id, run)
    run.done = this.loop(run)
  }

  async stop (id) {
    const run = this.runs.get(id)
    if (!run) return
    run.controller.abort(new TunnelError('stopped', 'Stopped'))
    await run.done
    if (this.runs.get(id) === run) this.runs.delete(id)
  }

  async save (input) {
    const rule = this.store.save(input)
    const run = this.runs.get(rule.id)
    if (run) {
      const restart = !run.finished && this.active
      await this.stop(rule.id)
      if (restart && this.active) this.start(rule.id)
    }
    return rule
  }

  async remove (id) {
    await this.stop(id)
    this.store.remove(id)
  }

  answer (id, promptId, value) {
    const run = this.runs.get(id)
    if (!run || !run.prompt || run.prompt.view.id !== promptId) {
      throw new TunnelError('no-prompt', 'This question is no longer relevant')
    }
    const { view } = run.prompt
    run.prompt.answer(value)
    if (value === null) return
    // Тот же вопрос могли задать и другие правила для этого сервера.
    for (const { prompt } of this.runs.values()) {
      if (prompt && ['kind', 'target', 'host', 'fingerprint'].every(key => prompt.view[key] === view[key])) {
        prompt.answer(value)
      }
    }
  }

  ask (run, question) {
    const { signal } = run.controller
    signal.throwIfAborted()
    if (run.background || run.wasRunning) {
      this.notify(run.rule, 'needs-input')
    }
    const previous = run.status
    run.status = 'needs-input'
    return new Promise((resolve, reject) => {
      const finish = () => {
        signal.removeEventListener('abort', onAbort)
        run.prompt = null
        run.status = previous
      }
      const onAbort = () => {
        finish()
        reject(signal.reason)
      }
      signal.addEventListener('abort', onAbort, { once: true })
      run.prompt = {
        view: { ...question, id: ++this.promptSeq },
        answer (value) {
          finish()
          if (value === null || value === undefined || value === '') {
            reject(new TunnelError('cancelled', 'Cancelled'))
          } else {
            resolve(value)
          }
        }
      }
    })
  }

  async loop (run) {
    const { rule, controller: { signal } } = run
    const label = rule.name || `${rule.type}:${rule.bindPort}`
    let attempt = 0
    while (!signal.aborted) {
      try {
        await this.session(run, () => { attempt = 0 })
      } catch (err) {
        if (signal.aborted) break
        run.error = describeError(err)
        this.log('error', `${label}: ${run.error.message}`)
        if (err instanceof TunnelError && err.fatal) {
          run.status = 'error'
          run.finished = true
          if ((run.background || run.wasRunning) && err.code !== 'cancelled') this.notify(rule, 'error', run.error)
          return
        }
      }
      const delay = Math.min(this.retryMin * 2 ** attempt++, RETRY_MAX)
      run.status = 'reconnecting'
      run.warning = null
      run.retryAt = Date.now() + delay
      await wait(delay, signal)
      run.retryAt = 0
    }
    run.status = 'stopped'
    run.finished = true
    this.log('info', `${label}: stopped`)
  }

  // Одно подключение: от входа до обрыва. Обрыв завершается исключением.
  async session (run, onRunning) {
    const { rule, controller: { signal } } = run
    const chain = this.resolveChain(rule.hostId)
    const { conn, close } = await connectChain(chain, {
      ...this.connectOptions,
      signal,
      secrets: this.secrets,
      ask: question => this.ask(run, question)
    })
    let onAbort
    const ended = new Promise(resolve => {
      onAbort = resolve
      conn.once('close', resolve)
      signal.addEventListener('abort', onAbort, { once: true })
    })
    let stop
    try {
      try {
        // Соединение могло закрыться, пока сервер решает, открывать ли порт.
        const opening = openForward(rule, conn, err => {
          run.warning = describeError(err)
          this.log('warn', `${rule.name || rule.bindPort}: ${err.message}`)
        })
        opening.catch(() => {})
        stop = await Promise.race([opening, ended.then(() => { throw new Error('SSH connection closed') })])
      } catch (err) {
        throw forwardError(err, rule, run.wasRunning)
      }
      if (!signal.aborted) {
        run.status = 'running'
        run.error = null
        run.wasRunning = true
        onRunning()
        this.log('info', `${rule.name || rule.bindPort}: running`)
      }
      await ended
      if (!signal.aborted) throw new Error('SSH connection lost')
    } finally {
      signal.removeEventListener('abort', onAbort)
      if (stop) {
        // Для Remote это запрос серверу: на мёртвом соединении ответа не будет.
        const stopping = Promise.resolve().then(stop).catch(() => {})
        await Promise.race([stopping, new Promise(resolve => setTimeout(resolve, 1000).unref())])
      }
      close()
    }
  }
}

module.exports = { TunnelManager }
