/* eslint-env browser */
/* global electerm, i18n */
(function () {
  const { t } = i18n
  const $ = id => document.getElementById(id)
  const POLL = 1000
  const LOOPBACK = /^(127\.\d+\.\d+\.\d+|::1|localhost)$/i

  const state = { rules: [], hosts: [], active: true, filter: '', hostsError: null, callError: null }
  let editing = null // правило, открытое в панели
  let rendered = ''
  let timer
  const busy = new Set()

  // props: className, text, on*, остальное — атрибуты
  function h (tag, props, ...children) {
    const node = document.createElement(tag)
    for (const [key, value] of Object.entries(props || {})) {
      if (value === undefined || value === null || value === false) continue
      if (key === 'text') node.textContent = value
      else if (key === 'className') node.className = value
      else if (key.startsWith('on')) node.addEventListener(key.slice(2), value)
      else if (key === 'checked' || key === 'value' || key === 'disabled') node[key] = value
      else node.setAttribute(key, value === true ? '' : value)
    }
    node.append(...children.filter(Boolean))
    return node
  }

  async function call (name, ...args) {
    const result = await electerm.call(name, ...args)
    if (result.ok) return result.value
    const err = new Error(i18n.error(result.error))
    Object.assign(err, result.error, { message: err.message })
    throw err
  }

  const hostOf = id => state.hosts.find(host => host.id === id)
  const address = (host, port) => (host.includes(':') ? `[${host}]` : host) + ':' + port

  function hostTitle (id) {
    const host = hostOf(id)
    return host ? host.title : (state.hosts.length ? t('hostGone') : '…')
  }

  function route (rule) {
    const server = hostTitle(rule.hostId)
    const loopback = LOOPBACK.test(rule.bindHost)
    const bind = address(loopback ? 'localhost' : rule.bindHost, rule.bindPort)
    if (rule.type === 'dynamic') return `SOCKS5 ${bind} → ${server}`
    const target = address(rule.destHost, rule.destPort)
    return rule.type === 'local' ? `${bind} → ${server} → ${target}` : `${server} (${loopback ? rule.bindPort : bind}) → ${target}`
  }

  const nameOf = rule => rule.name || route(rule)

  async function refresh () {
    clearTimeout(timer)
    try {
      const { active, rules } = await call('getState')
      Object.assign(state, { active, rules, callError: null })
    } catch (err) {
      state.callError = err.message
    }
    render()
    clearTimeout(timer)
    timer = setTimeout(refresh, POLL)
  }

  async function loadHosts () {
    try {
      state.hosts = await call('listHosts')
      state.hostsError = null
    } catch (err) {
      state.hostsError = err.message
    }
    render()
  }

  // Действие с правилом: ошибка показывается в шапке до следующего действия.
  async function act (id, name, ...args) {
    if (busy.has(id)) return
    busy.add(id)
    state.actionError = null
    render()
    try {
      await call(name, id, ...args)
    } catch (err) {
      state.actionError = err.message
    } finally {
      busy.delete(id)
    }
    await refresh()
  }

  function promptBlock (rule) {
    const { prompt } = rule
    const answer = value => act(rule.id, 'answerPrompt', prompt.id, value)
    const cancel = h('button', { className: 'plain', type: 'button', text: t('cancel'), onclick: () => answer(null) })
    if (prompt.kind === 'host-key') {
      return h('div', { className: 'prompt' },
        h('p', { text: t('askHostKey', prompt) }),
        h('code', { text: `${prompt.keyType} ${prompt.fingerprint}` }),
        prompt.otherKeyKnown && h('p', { className: 'warn', text: t('otherKeyKnown') }),
        h('div', { className: 'row' },
          h('button', { className: 'primary', type: 'button', text: t('trust'), onclick: () => answer(true) }), cancel))
    }
    const label = t(prompt.kind === 'password' ? 'askPassword' : 'askPassphrase', prompt)
    const input = h('input', { type: 'password', autocomplete: 'off', 'aria-label': label, required: true })
    return h('form', {
      className: 'prompt',
      onsubmit (evt) {
        evt.preventDefault()
        answer(input.value)
      }
    },
    h('p', { text: label }),
    prompt.retry && h('p', { className: 'warn', text: t('retry') }),
    input,
    h('small', { text: t('memoryOnly') }),
    h('div', { className: 'row' }, h('button', { className: 'primary', type: 'submit', text: t('submit') }), cancel))
  }

  function statusText (rule) {
    let text = t(rule.status)
    if (rule.retryAt) {
      const seconds = Math.max(0, Math.ceil((rule.retryAt - Date.now()) / 1000))
      if (seconds) text += ', ' + t('retryIn', { seconds })
    }
    return text
  }

  function card (rule) {
    const on = !['stopped', 'error'].includes(rule.status)
    const name = nameOf(rule)
    const bad = rule.error && rule.status !== 'running' && rule.error.code !== 'cancelled'
    return h('article', { className: `card ${rule.status}${editing && editing.id === rule.id ? ' selected' : ''}`, 'data-id': rule.id },
      h('div', { className: 'card-main' },
        h('button', { className: 'card-open', type: 'button', 'aria-label': t('edit', { name }), onclick: () => openPanel(rule) },
          h('span', { className: 'badge', 'aria-hidden': 'true', text: rule.type[0].toUpperCase() }),
          h('span', { className: 'card-text' },
            h('span', { className: 'card-name', text: name, title: name }),
            rule.name && h('span', { className: 'card-route', text: route(rule), title: route(rule) }),
            h('span', { className: 'card-status', text: statusText(rule) }))),
        h('label', { className: 'switch' },
          h('input', {
            type: 'checkbox',
            role: 'switch',
            'aria-label': t('toggle', { name }),
            checked: on,
            disabled: busy.has(rule.id) || !state.active,
            onchange: () => act(rule.id, on ? 'stopRule' : 'startRule')
          }),
          h('span'))),
      bad && h('p', { className: 'card-note bad', text: i18n.error(rule.error) }),
      rule.status === 'running' && rule.warning &&
        h('p', { className: 'card-note dim', text: t('lastWarning', { message: i18n.error(rule.warning) }) }),
      rule.prompt && promptBlock(rule))
  }

  function render () {
    const needle = state.filter.trim().toLowerCase()
    const visible = state.rules.filter(rule => `${rule.name} ${route(rule)}`.toLowerCase().includes(needle))
    // Перерисовываем только при изменениях: иначе опрос сбивал бы фокус и ввод.
    const key = JSON.stringify([
      visible.map(rule => [rule, statusText(rule), busy.has(rule.id)]),
      state.hosts, state.active, state.callError, state.actionError, state.hostsError,
      editing && editing.id, document.documentElement.lang
    ])
    if (key === rendered) return
    rendered = key

    const message = state.callError || state.actionError || state.hostsError || (state.active ? '' : t('inactive'))
    $('banner').hidden = !message
    $('banner').textContent = message

    const list = $('list')
    const focus = keepInput(list)
    const cards = visible.map(card)
    list.replaceChildren(...(cards.length
      ? cards
      : [h('p', { className: 'empty', text: t(state.rules.length ? 'noMatch' : 'empty') })]))
    focus()
  }

  // Соседняя карточка может обновиться, пока пользователь вводит пароль.
  function keepInput (list) {
    const values = new Map()
    for (const input of list.querySelectorAll('.prompt input')) {
      values.set(input.closest('.card').dataset.id + input.getAttribute('aria-label'), input.value)
    }
    const active = list.contains(document.activeElement) ? document.activeElement : null
    const label = active && active.getAttribute('aria-label')
    const id = active && active.closest('.card').dataset.id
    return () => {
      for (const input of list.querySelectorAll('.prompt input')) {
        const value = values.get(input.closest('.card').dataset.id + input.getAttribute('aria-label'))
        if (value) input.value = value
      }
      if (!label) return
      for (const node of list.querySelectorAll('[aria-label]')) {
        if (node.getAttribute('aria-label') === label && node.closest('.card').dataset.id === id) return node.focus()
      }
    }
  }

  function scheme (type) {
    const node = (x, label, entry) => `<rect class="node${entry ? ' entry' : ''}" x="${x}" y="8" width="84" height="40" rx="6"/><text x="${x + 42}" y="32">${label}</text>`
    const wire = (x, ssh, back) => {
      const line = `M${x} 28h28`
      const arrow = back ? `M${x + 6} 23l-5 5l5 5` : `M${x + 22} 23l5 5l-5 5`
      return `${ssh ? `<path class="wire ssh" d="${line}"/>` : ''}<path class="wire" d="${line}"/><path class="wire" d="${arrow}"/>`
    }
    const pc = t('thisComputer')
    const parts = type === 'remote'
      ? node(0, t('server'), true) + wire(84, true) + node(112, pc) + wire(196) + node(224, t('destination'))
      : node(0, pc, true) + wire(84, true) + node(112, t('server')) + wire(196) + node(224, t(type === 'local' ? 'destination' : 'internet'))
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg')
    svg.setAttribute('viewBox', '-1 0 310 56')
    svg.setAttribute('class', 'scheme')
    svg.setAttribute('aria-hidden', 'true')
    svg.innerHTML = parts // только строки из i18n.js
    return svg
  }

  function hostPicker (draft, onPick) {
    const input = h('input', {
      type: 'text',
      role: 'combobox',
      name: 'hostId',
      autocomplete: 'off',
      'aria-expanded': 'false',
      'aria-controls': 'host-options',
      'aria-autocomplete': 'list',
      placeholder: t('hostPlaceholder')
    })
    const options = h('ul', { id: 'host-options', className: 'options', role: 'listbox', hidden: true })
    let matches = []
    let active = 0
    const label = () => draft.hostId ? hostTitle(draft.hostId) : ''
    input.value = label()

    function show (query) {
      const needle = query.trim().toLowerCase()
      matches = state.hosts.filter(host => `${host.title} ${host.host} ${host.group}`.toLowerCase().includes(needle))
      active = Math.max(0, matches.findIndex(host => host.id === draft.hostId))
      paint()
      options.hidden = false
      input.setAttribute('aria-expanded', 'true')
    }
    function paint () {
      options.replaceChildren(...(matches.length
        ? matches.map((host, i) => h('li', {
          id: 'host-option-' + i,
          role: 'option',
          className: i === active ? 'active' : '',
          'aria-selected': String(i === active),
          // mousedown, а не click: иначе поле раньше потеряет фокус
          onmousedown (evt) { evt.preventDefault(); pick(host) }
        }, host.title, h('small', { text: [address(host.host, host.port), host.group].filter(Boolean).join(' · ') })))
        : [h('li', { text: t('noHosts') })]))
      if (matches.length) input.setAttribute('aria-activedescendant', 'host-option-' + active)
      else input.removeAttribute('aria-activedescendant')
      const current = options.children[active]
      if (current) current.scrollIntoView({ block: 'nearest' })
    }
    function hide () {
      options.hidden = true
      input.setAttribute('aria-expanded', 'false')
      input.removeAttribute('aria-activedescendant')
      input.value = label()
    }
    function pick (host) {
      draft.hostId = host.id
      hide()
      onPick()
    }
    input.addEventListener('focus', () => { input.select(); show('') })
    input.addEventListener('click', () => { if (options.hidden) show('') })
    input.addEventListener('input', () => show(input.value))
    input.addEventListener('blur', hide)
    input.addEventListener('keydown', evt => {
      if (evt.key === 'ArrowDown' || evt.key === 'ArrowUp') {
        evt.preventDefault()
        if (options.hidden) return show('')
        if (!matches.length) return
        active = (active + (evt.key === 'ArrowDown' ? 1 : matches.length - 1)) % matches.length
        options.hidden = false
        paint()
      } else if (evt.key === 'Enter' && !options.hidden) {
        evt.preventDefault()
        if (matches[active]) pick(matches[active])
      } else if (evt.key === 'Escape' && !options.hidden) {
        evt.stopPropagation()
        hide()
      }
    })
    return h('div', { className: 'combo' }, input, options)
  }

  function openPanel (rule) {
    loadHosts()
    editing = rule
      ? { ...rule }
      : { type: 'local', name: '', bindHost: '127.0.0.1', bindPort: '', hostId: '', destHost: '', destPort: '', autoStart: false }
    drawPanel()
    render()
    const first = $('panel').querySelector(rule ? '[name=name]' : '[name=type]:checked')
    if (first) first.focus()
  }

  function closePanel () {
    const id = editing && editing.id
    editing = null
    $('panel').hidden = true
    $('panel').replaceChildren()
    render()
    const opener = [...document.querySelectorAll('.card')].find(node => node.dataset.id === id)
    ;(opener ? opener.querySelector('.card-open') : $('add')).focus()
  }

  function drawPanel () {
    const draft = editing
    const panel = $('panel')
    const error = h('p', { className: 'form-error', role: 'alert', hidden: true })
    const note = h('p', { className: 'form-note warn' })

    function updateNote () {
      const open = draft.bindHost.trim() && !LOOPBACK.test(draft.bindHost.trim())
      note.hidden = !open
      note.textContent = t({ local: 'exposedLocal', remote: 'exposedRemote', dynamic: 'exposedSocks' }[draft.type])
    }
    const field = (name, label, props = {}) => h('label', { className: 'field' },
      h('span', { text: label }),
      h('input', {
        type: 'text',
        name,
        autocomplete: 'off',
        spellcheck: 'false',
        value: String(draft[name] ?? ''),
        oninput (evt) {
          draft[name] = evt.target.value
          evt.target.removeAttribute('aria-invalid')
          if (name === 'bindHost') updateNote()
        },
        ...props
      }))
    const portField = (name, label) => field(name, label, { inputmode: 'numeric', maxlength: 5 })

    async function save (evt) {
      evt.preventDefault()
      const submit = form.querySelector('[type=submit]')
      submit.disabled = true
      error.hidden = true
      try {
        await call('saveRule', draft)
        closePanel()
        await refresh()
      } catch (err) {
        submit.disabled = false
        error.textContent = err.message
        error.hidden = false
        const name = err.code === 'no-host' ? 'hostId' : (err.params || {}).field
        const input = name && form.elements[name]
        if (input) {
          input.setAttribute('aria-invalid', 'true')
          input.focus()
        }
      }
    }

    async function remove () {
      if (!window.confirm(t('confirmRemove'))) return
      closePanel()
      await act(draft.id, 'deleteRule')
    }

    const form = h('form', { onsubmit: save, novalidate: true },
      h('div', { className: 'types', role: 'radiogroup', 'aria-label': t('type') },
        ...['local', 'remote', 'dynamic'].map(type => h('label', {},
          h('input', {
            type: 'radio',
            name: 'type',
            value: type,
            checked: draft.type === type,
            onchange () {
              draft.type = type
              drawPanel()
              panel.querySelector('[name=type]:checked').focus()
            }
          }),
          h('span', { text: t(type) })))),
      scheme(draft.type),
      h('p', { className: 'hint', text: t(draft.type + 'Hint') }),
      field('name', t('name')),
      h('div', { className: 'pair' },
        field('bindHost', t('bindHost'), { placeholder: '127.0.0.1' }),
        portField('bindPort', t(draft.type === 'remote' ? 'bindPortRemote' : 'bindPortLocal'))),
      note,
      h('label', { className: 'field' }, h('span', { text: t('host') }),
        hostPicker(draft, () => form.elements.hostId.removeAttribute('aria-invalid'))),
      draft.type !== 'dynamic' && h('div', { className: 'pair' },
        field('destHost', t('destHost'), { placeholder: draft.type === 'local' ? '10.0.0.1' : '127.0.0.1' }),
        portField('destPort', t('destPort'))),
      h('label', { className: 'check' },
        h('input', { type: 'checkbox', name: 'autoStart', checked: draft.autoStart, onchange (evt) { draft.autoStart = evt.target.checked } }),
        h('span', { text: t('autoStart') })),
      error,
      h('div', { className: 'row' },
        h('button', { className: 'primary', type: 'submit', text: t('save') }),
        h('button', { className: 'plain', type: 'button', text: t('cancel'), onclick: closePanel }),
        draft.id && h('button', { className: 'danger', type: 'button', text: t('remove'), onclick: remove })))

    updateNote()
    panel.replaceChildren(
      h('div', { className: 'panel-head' },
        h('h2', { text: t(draft.id ? 'editRule' : 'newRule') }),
        h('button', { className: 'icon', type: 'button', 'aria-label': t('close'), text: '×', onclick: closePanel })),
      form)
    panel.hidden = false
  }

  function setLanguage (language) {
    i18n.use(language)
    $('add').textContent = t('add')
    $('filter').placeholder = t('search')
    $('filter').setAttribute('aria-label', t('search'))
    if (editing) drawPanel()
    render()
  }

  $('add').addEventListener('click', () => openPanel())
  $('filter').addEventListener('input', evt => {
    state.filter = evt.target.value
    render()
  })
  document.addEventListener('keydown', evt => {
    if (evt.key === 'Escape' && editing) closePanel()
  })

  electerm.onLanguageChange = setLanguage
  electerm.ready.then(async init => {
    setLanguage(init.language)
    await loadHosts()
    await refresh()
  })
})()
