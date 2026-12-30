'use strict';

const pick = id => document.getElementById(id);
const status = pick('status');
const states = {
  PENDING: '待批准', APPROVED: '已批准', CLAIMED: '已领取', RUNNING: '执行中',
  SUCCEEDED: '已完成', FAILED: '失败', CANCEL_REQUESTED: '已请求取消',
  CANCELLED: '已取消', DENIED: '已拒绝', EXPIRED: '已过期', UNKNOWN: '结果待核实',
};
const message = {
  AUTH_REQUIRED: '会话已失效，请重新登录。',
  FORBIDDEN: '此操作未获授权。',
  NOT_FOUND: '找不到可访问的记录。',
  INVALID_INPUT: '输入不符合要求，请检查后再试。',
  STATE_CONFLICT: '记录已变更，或同一目标已有待办，请刷新核对。',
  AUTHORIZATION_EXPIRED: '这次验证或申请已过期，请按当前状态继续。',
  RATE_LIMIT: '操作太频繁，请稍后再试。',
  DEPENDENCY_UNAVAILABLE: '依赖暂不可用，请稍后刷新检查结果。',
};
let csrf;
let actions = [];
let targetPolicies = [];
let credentials = [];
let poll;

async function api(path, body, method = body === undefined ? 'GET' : 'POST') {
  const response = await fetch(path, {
    method,
    headers: body === undefined ? {} : { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
    body: body === undefined ? undefined : JSON.stringify(body),
    cache: 'no-store',
    credentials: 'same-origin',
    redirect: 'error',
  });
  if (!response.ok) {
    const info = await response.json();
    if (response.status === 401) await enter();
    throw Error(message[info.code] ?? '操作未完成。');
  }
  return response.status === 204 ? undefined : response.json();
}

function node(tag, content) {
  const element = document.createElement(tag);
  if (content !== undefined) element.textContent = content;
  return element;
}

function available(element, action) {
  return async event => {
    event.preventDefault();
    element.disabled = true;
    status.textContent = '';
    try {
      await action();
    } catch (error) {
      status.textContent = error.name === 'NotAllowedError' ? '通行密钥验证未完成。请确认系统提示。' : error.message;
    } finally {
      element.disabled = false;
    }
  };
}

function button(label, action, main = false) {
  const element = node('button', label);
  element.type = 'button';
  if (main) element.className = 'primary';
  element.addEventListener('click', available(element, action));
  return element;
}

function event(name, type, action) {
  const element = pick(name);
  element.addEventListener(type, available(type === 'submit' ? element.querySelector('button[type="submit"]') : element, action));
}

function metadata(pairs) {
  const list = node('dl');
  for (const [label, value] of pairs) list.append(node('dt', label), node('dd', value));
  return list;
}

function options(element, entries) {
  element.replaceChildren(...entries.map(([value, label]) => {
    const entry = node('option', label);
    entry.value = value;
    return entry;
  }));
}

function date(value) {
  return new Date(value).toLocaleString();
}

async function authenticate(challenge) {
  return {
    challengeId: challenge.challengeId,
    credential: await SimpleWebAuthnBrowser.startAuthentication({ optionsJSON: challenge.options }),
  };
}

async function register(challenge) {
  return {
    challengeId: challenge.challengeId,
    credential: await SimpleWebAuthnBrowser.startRegistration({ optionsJSON: challenge.options }),
  };
}

async function proof(operation, objectId) {
  return authenticate(await api('/v1/auth/challenge', { operation, ...(objectId ? { objectId } : {}) }));
}

async function enter(info) {
  const session = info ?? await api('/v1/session');
  csrf = session.csrf;
  pick('entry').hidden = session.authenticated;
  pick('dashboard').hidden = !session.authenticated;
  pick('logout').hidden = !session.authenticated;
  pick('setup').hidden = !session.setupRequired;
  pick('signin').hidden = session.setupRequired;
  pick('entry-title').textContent = session.setupRequired ? '初始化所有者' : '登录';
  clearTimeout(poll);
  if (session.authenticated) await refresh();
  else {
    for (const id of ['request-list', 'secret-list', 'target-list', 'factor-list', 'audit-list']) pick(id).replaceChildren();
    for (const id of ['setup-code', 'secret-value']) pick(id).value = '';
  }
}

function renderRequest(request) {
  const row = node('article');
  const assign = request.actionId === 'gitlab.runner.assign.v1';
  const actionTitle = assign ? '分配已有 Runner' : '只读磁盘查询';
  row.append(
    node('h3', request.targetAlias + ' · ' + (states[request.state] ?? request.state)),
    metadata([
      ['动作', actionTitle], ['来源', request.source === 'core' ? 'OpenRemote · ' + request.client : '本地网页 · 所有者'],
      ...(assign ? [['源项目', String(request.targetPolicy.sourceProjectId)], ['目标项目', String(request.targetPolicy.projectId)],
        ['Runner', String(request.targetPolicy.runnerId)]] : [['卷', request.params.volumeRef]]),
      ...(request.targetPolicy.hostFingerprint ? [['主机指纹', request.targetPolicy.hostFingerprint]] : []),
      ['凭据版本', String(request.version)],
      ['影响', assign ? '最多添加一条 Runner 项目关系' : '只读，最多执行一次'], ['截止', date(request.expiresAt)],
    ]),
  );
  if (request.state === 'UNKNOWN') row.append(node('p', '执行结果待核实。请对账后再处理。'));
  else if (request.reasonCode) row.append(node('small', request.reasonCode));
  if (request.result && assign) row.append(metadata([
    ['目标项目', String(request.result.projectId)], ['Runner', String(request.result.runnerId)],
    ['关系', ({ ASSIGNED: '已分配', ALREADY_PRESENT: '已存在', CONFIRMED_PRESENT: '对账已确认存在' })[request.result.relation]],
  ]));
  else if (request.result) row.append(metadata([
    ['总量（字节）', request.result.capacityBytes.toLocaleString()],
    ['已用（字节）', request.result.usedBytes.toLocaleString()],
    ['可用（字节）', request.result.availableBytes.toLocaleString()],
  ]));
  const controls = node('div');
  controls.className = 'controls';
  const path = '/v1/requests/' + request.id;
  if (assign && request.state === 'UNKNOWN') {
    controls.append(button('核对上游关系', async () => {
      const assertion = await authenticate(await api(path + '/reconcile/challenge', {}));
      await api(path + '/reconcile', assertion);
      await refreshRequests();
    }));
  }
  if (request.state === 'PENDING') {
    controls.append(
      button('批准一次', async () => {
        const assertion = await authenticate(await api(path + '/challenge', {}));
        await api(path + '/approve', assertion);
        await refreshRequests();
      }, true),
      button('拒绝', async () => { await api(path + '/deny', {}); await refreshRequests(); }),
    );
  }
  if (['PENDING', 'APPROVED', 'CLAIMED', 'RUNNING'].includes(request.state)) {
    controls.append(button('取消', async () => { await api(path + '/cancel', {}); await refreshRequests(); }));
  }
  const link = node('a', '查看此审批单');
  link.href = '/requests/' + request.id;
  controls.append(link);
  row.append(controls);
  return row;
}

async function refreshRequests() {
  clearTimeout(poll);
  if (pick('dashboard').hidden) return;
  const detail = /^\/requests\/([0-9a-f-]{36})$/.exec(location.pathname);
  const records = detail ? [await api('/v1/requests/' + detail[1])] : await api('/v1/requests');
  pick('request-list').replaceChildren(...records.map(renderRequest));
  if (detail) {
    const all = node('a', '返回全部审批');
    all.href = '/#requests';
    pick('request-list').prepend(all);
  }
  if (records.some(row => ['APPROVED', 'CLAIMED', 'RUNNING', 'CANCEL_REQUESTED'].includes(row.state))) {
    poll = setTimeout(() => refreshRequests().catch(error => { status.textContent = error.message; }), 850);
  }
}

function renderSecret(secret) {
  const row = node('article');
  const path = '/v1/secrets/' + secret.id;
  row.append(node('h3', secret.alias), metadata([
    ['状态', ({ ACTIVE: '有效', DISABLED: '已停用', REVOKED: '已记录上游撤销' })[secret.status]],
    ['当前版本', String(secret.version)], ['最近使用', secret.lastUsedAt ? date(secret.lastUsedAt) : '尚无'],
  ]));
  const controls = node('div');
  controls.className = 'controls';
  if (secret.status === 'ACTIVE') {
    const form = node('form');
    form.autocomplete = 'off';
    const label = node('label', '新版本内容');
    label.htmlFor = 'rotate-' + secret.id;
    const input = node('textarea');
    input.id = label.htmlFor;
    input.autocomplete = 'off';
    input.spellcheck = false;
    input.required = true;
    input.maxLength = 8192;
    const save = node('button', '验证并替换');
    save.type = 'submit';
    form.addEventListener('submit', available(save, async () => {
      const value = input.value;
      input.value = '';
      await api(path + '/versions', {
        value, expectedVersion: secret.version, proof: await proof('secret-rotate', secret.id),
      });
      await refresh();
    }));
    form.append(label, input, save);
    row.append(form);
    controls.append(button('停用', async () => {
      await api(path + '/disable', { proof: await proof('secret-disable', secret.id) });
      await refresh();
    }));
  }
  if (secret.status !== 'REVOKED') {
    controls.append(button('确认已在上游撤销', async () => {
      if (!confirm('确认凭据已在上游撤销。')) return;
      await api(path + '/revoke', { proof: await proof('secret-revoke', secret.id) });
      await refresh();
    }));
  }
  if (secret.status !== 'ACTIVE') {
    controls.append(button('删除', async () => {
      if (!confirm('删除此处保存的凭据版本。')) return;
      await api(path, { proof: await proof('secret-delete', secret.id) }, 'DELETE');
      await refresh();
    }));
  }
  row.append(controls);
  return row;
}

async function refresh() {
  const [secrets, targets, policies, configuredActions, factors, audit, integration] = await Promise.all([
    api('/v1/secrets'), api('/v1/targets'), api('/v1/targets/policies'), api('/v1/actions'),
    api('/v1/authenticators'), api('/v1/audit'), api('/v1/features'),
  ]);
  actions = configuredActions;
  targetPolicies = policies;
  credentials = secrets;
  pick('link-core').hidden = !integration.enabled;
  pick('secret-list').replaceChildren(...secrets.map(renderSecret));
  pick('secret-kind').querySelector('[value="synthetic"]').hidden = !policies.some(policy => policy.kind === 'synthetic');
  pick('request-form').hidden = !actions.length;
  pick('no-actions').hidden = !!actions.length;
  pick('target-form').hidden = !policies.length;
  options(pick('action'), actions.map(action => [action.targetRef, action.alias + (action.actionId === 'gitlab.runner.assign.v1' ? ' · 分配已有 Runner' : ' · 磁盘查询')]));
  options(pick('fixture'), policies.map(policy => [policy.ref, policy.ref]));
  showCredentials();
  pick('target-list').replaceChildren(...targets.map(target => node('p', target.alias)));
  pick('factor-list').replaceChildren(...factors.map(factor => {
    const row = node('article');
    row.append(node('p', date(factor.createdAt) + (factor.disabled ? ' · 已停用' : factor.current ? ' · 当前会话' : ' · 可用')));
    if (!factor.disabled && !factor.current) row.append(button('停用这枚通行密钥', async () => {
      await api('/v1/authenticators/' + factor.id + '/disable', { proof: await proof('factor-disable', factor.id) });
      await refresh();
    }));
    return row;
  }));
  pick('audit-list').replaceChildren(...audit.slice(0, 20).map(record =>
    node('p', date(record.recordedAt) + ' · ' + record.event + ' · ' + record.outcome)));
  await refreshRequests();
}

function showCredentials() {
  const activePolicy = targetPolicies.find(policy => policy.ref === pick('fixture').value);
  options(pick('target-secret'), credentials.filter(secret => secret.kind === activePolicy?.kind && secret.status === 'ACTIVE')
    .map(secret => [secret.id, secret.alias]));
}

pick('fixture').addEventListener('change', showCredentials);
event('link-core', 'click', async () => {
  const detail = /^\/requests\/([0-9a-f-]{36})$/.exec(location.pathname);
  const response = await api('/v1/integrations/core/begin', detail ? { returnId: detail[1] } : {});
  location.assign(response.url);
});
event('setup', 'submit', async () => {
  const code = pick('setup-code').value;
  pick('setup-code').value = '';
  await enter(await api('/v1/setup/finish', await register(await api('/v1/setup', { code }))));
});
event('signin', 'click', async () => {
  await enter(await api('/v1/auth/finish', await authenticate(await api('/v1/auth/begin', {}))));
});
event('logout', 'click', async () => { await api('/v1/auth/logout', {}); await enter(); });
event('refresh', 'click', refresh);
event('add-factor', 'click', async () => {
  const challenge = await api('/v1/authenticators/begin', { proof: await proof('factor-add') });
  await api('/v1/authenticators/finish', await register(challenge));
  await refresh();
});
event('secret-form', 'submit', async () => {
  const value = pick('secret-value').value;
  pick('secret-value').value = '';
  await api('/v1/secrets', {
    alias: pick('secret-alias').value,
    kind: pick('secret-kind').value,
    value, proof: await proof('secret-add'),
  });
  await refresh();
});
event('target-form', 'submit', async () => {
  await api('/v1/targets', {
    alias: pick('target-alias').value,
    fixture: pick('fixture').value,
    secretId: pick('target-secret').value,
    proof: await proof('target-add'),
  });
  await refresh();
});
event('request-form', 'submit', async () => {
  const action = actions.find(item => item.targetRef === pick('action').value);
  if (action) {
    const { alias, ...request } = action;
    await api('/v1/requests', { ...request, requestKey: crypto.randomUUID() });
    await refreshRequests();
  }
});
enter().catch(error => { status.textContent = error.message; });
