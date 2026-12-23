'use strict'

// `code` переводится в интерфейсе, `message` остаётся для журнала.
// `fatal` означает, что повторное подключение ничего не изменит.
class TunnelError extends Error {
  constructor (code, message, { params = {}, fatal = true } = {}) {
    super(message || code)
    this.name = 'TunnelError'
    this.code = code
    this.params = params
    this.fatal = fatal
  }
}

function describeError (err) {
  return {
    code: err instanceof TunnelError ? err.code : 'other',
    message: String((err && err.message) || err),
    params: (err instanceof TunnelError && err.params) || {}
  }
}

module.exports = { TunnelError, describeError }
