'use strict'

const path = require('path')
const api = require('@electerm/widget-api')
const { BookmarkSource } = require('./lib/bookmarks')
const { RuleStore } = require('./lib/rules')
const { TunnelManager } = require('./lib/tunnel-manager')
const { describeError } = require('./lib/errors')

// Виджет установлен в <data dir>/widgets/<id>/
const dataDir = path.resolve(__dirname, '..', '..')

let context

function getContext () {
  if (!context) {
    const bookmarks = new BookmarkSource({ dataDir, decrypt: data => api.secret.decrypt(data) })
    // Правила лежат вне папки виджета: при переустановке electerm её удаляет.
    const store = new RuleStore(path.join(dataDir, 'port-forwarding.json'))
    const manager = new TunnelManager({
      store,
      resolveChain: id => bookmarks.resolveChain(id),
      log: (level, message) => api.log(level, message),
      notify (rule, kind, error) {
        if (!api.capabilities.notify) return
        const name = rule.name || `:${rule.bindPort}`
        api.notify({
          title: `Port Forwarding: ${name}`,
          message: kind === 'needs-input' ? 'Needs your input / Нужен ваш ответ' : error.message
        })
      }
    })
    context = { bookmarks, manager }
  }
  return context
}

// Мост electerm передаёт из ошибки только текст, а интерфейсу нужен код.
function action (fn) {
  return async (...args) => {
    try {
      return { ok: true, value: await fn(getContext(), ...args) }
    } catch (err) {
      return { ok: false, error: describeError(err) }
    }
  }
}

module.exports = {
  widgetRun () {
    return {
      instanceId: `port-forwarding-${Date.now()}`,
      async start () {
        getContext().manager.open()
        return { success: true, msg: 'Port Forwarding is ready' }
      },
      async stop () {
        await getContext().manager.close()
      }
    }
  },
  getState: action(({ manager }) => ({ active: manager.active, rules: manager.state() })),
  listHosts: action(({ bookmarks }) => bookmarks.listHosts()),
  saveRule: action(({ manager }, rule) => manager.save(rule)),
  deleteRule: action(({ manager }, id) => manager.remove(id)),
  startRule: action(({ manager }, id) => { manager.start(id) }),
  stopRule: action(({ manager }, id) => manager.stop(id)),
  answerPrompt: action(({ manager }, id, promptId, value) => { manager.answer(id, promptId, value) })
}
