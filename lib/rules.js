'use strict'

const fs = require('fs')
const path = require('path')
const { randomUUID } = require('crypto')
const { TunnelError } = require('./errors')

const TYPES = ['local', 'remote', 'dynamic']

function text (value) {
  return typeof value === 'string' ? value.trim() : ''
}

function port (value, field) {
  const number = typeof value === 'string' && /^\s*\d+\s*$/.test(value) ? Number(value) : value
  if (!Number.isInteger(number) || number < 1 || number > 65535) {
    throw new TunnelError('invalid-port', `${field}: port must be between 1 and 65535`, { params: { field } })
  }
  return number
}

function host (value, field) {
  const result = text(value)
  if (!result || /[\s/]/.test(result)) {
    throw new TunnelError('invalid-host', `${field}: invalid address`, { params: { field } })
  }
  return result.replace(/^\[(.*)\]$/, '$1')
}

function normalizeRule (input) {
  const rule = input && typeof input === 'object' ? input : {}
  if (!TYPES.includes(rule.type)) throw new TunnelError('invalid-type', 'Unknown rule type')
  const hostId = text(rule.hostId)
  if (!hostId) throw new TunnelError('no-host', 'SSH host is not selected')
  const result = {
    id: text(rule.id) || randomUUID(),
    name: text(rule.name).slice(0, 200),
    type: rule.type,
    bindHost: host(text(rule.bindHost) || '127.0.0.1', 'bindHost'),
    bindPort: port(rule.bindPort, 'bindPort'),
    hostId,
    autoStart: rule.autoStart === true
  }
  if (rule.type !== 'dynamic') {
    result.destHost = host(rule.destHost, 'destHost')
    result.destPort = port(rule.destPort, 'destPort')
  }
  return result
}

class RuleStore {
  constructor (file) {
    this.file = file
    this.rules = this.load()
  }

  load () {
    let source
    try {
      source = fs.readFileSync(this.file, 'utf8')
    } catch (err) {
      if (err.code === 'ENOENT') return []
      throw err
    }
    let list
    try {
      list = JSON.parse(source).rules
      if (!Array.isArray(list)) throw new Error('no rules list')
    } catch {
      // Не перезаписываем повреждённый файл: его ещё можно починить руками.
      fs.renameSync(this.file, `${this.file}.broken-${Date.now()}`)
      return []
    }
    const rules = []
    for (const item of list) {
      try {
        rules.push(normalizeRule(item))
      } catch { /* одно неверное правило не должно скрывать остальные */ }
    }
    return rules
  }

  write (rules) {
    fs.mkdirSync(path.dirname(this.file), { recursive: true })
    const temp = `${this.file}.${process.pid}.tmp`
    fs.writeFileSync(temp, JSON.stringify({ version: 1, rules }, null, 2) + '\n', { mode: 0o600 })
    fs.renameSync(temp, this.file)
    this.rules = rules
  }

  list () {
    return this.rules
  }

  get (id) {
    const rule = this.rules.find(item => item.id === id)
    if (!rule) throw new TunnelError('no-rule', 'Rule not found')
    return rule
  }

  save (input) {
    const rule = normalizeRule(input)
    const exists = this.rules.some(item => item.id === rule.id)
    this.write(exists
      ? this.rules.map(item => item.id === rule.id ? rule : item)
      : [...this.rules, rule])
    return rule
  }

  remove (id) {
    this.write(this.rules.filter(item => item.id !== id))
  }
}

module.exports = { RuleStore, normalizeRule }
