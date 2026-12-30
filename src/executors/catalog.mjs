import { isIP } from 'node:net';
import { readFileSync } from 'node:fs';
import { localAction, sha } from '../common.mjs';
import { queryDisk } from './ssh.mjs';
import { assignRunner, reconcileRunner } from './gitlab.mjs';

export const diskAction = 'ssh.disk.v1';
export const assignAction = 'gitlab.runner.assign.v1';
export const actionIds = [localAction, diskAction, assignAction];
const id = /^[a-z0-9-]{1,40}$/;
const fingerprint = /^SHA256:[A-Za-z0-9+/]{43}$/;

function exact(record, fields) {
  if (!record || typeof record !== 'object' || Array.isArray(record) ||
      Object.keys(record).sort().join(',') !== fields.slice().sort().join(',')) throw Error('Target policy has unexpected fields');
}
const positive = value => Number.isSafeInteger(value) && value > 0;

export function buildCatalog(policies, { enableSsh, enableAssign, ca } = {}) {
  if (!Array.isArray(policies) || policies.length > 64) throw Error('Invalid target policy list');
  const entries = new Map();
  for (const policy of policies) {
    if (!id.test(policy?.ref) || entries.has(policy.ref)) throw Error('Invalid or duplicate target reference');
    let kind, run, reconcile, permission, params, canonical;
    if (policy.actionId === diskAction) {
      exact(policy, ['ref', 'actionId', 'address', 'port', 'username', 'hostFingerprint']);
      if (!isIP(policy.address) || !positive(policy.port) || policy.port > 65535 ||
          !/^[A-Za-z0-9._-]{1,64}$/.test(policy.username) || !fingerprint.test(policy.hostFingerprint)) {
        throw Error('Invalid SSH target policy');
      }
      if (!enableSsh) continue;
      kind = 'ssh_private_key';
      run = (material, context) => queryDisk(policy, material, context);
      permission = 'read-only';
      params = { volumeRef: 'root' };
      canonical = [policy.address, policy.port, policy.username, policy.hostFingerprint, 'root'];
    } else if (policy.actionId === assignAction) {
      exact(policy, ['ref', 'actionId', 'origin', 'sourceProjectId', 'projectId', 'namespaceId', 'runnerId', 'tags']);
      const parsed = new URL(policy.origin);
      if (parsed.protocol !== 'https:' || parsed.origin !== policy.origin ||
          ![policy.sourceProjectId, policy.projectId, policy.namespaceId, policy.runnerId].every(positive) ||
          policy.sourceProjectId === policy.projectId || !Array.isArray(policy.tags) ||
          !policy.tags.length || policy.tags.length > 10 ||
          policy.tags.some(tag => typeof tag !== 'string' || !/^[a-zA-Z0-9_.-]{1,48}$/.test(tag)) ||
          new Set(policy.tags).size !== policy.tags.length) throw Error('Invalid GitLab assignment policy');
      if (!enableAssign) continue;
      const pinned = { ...policy, tags: [...policy.tags].sort(), ca };
      kind = 'gitlab_api_token';
      run = (material, context) => assignRunner(pinned, material, context);
      reconcile = (material, context) => reconcileRunner(pinned, material, context);
      permission = 'assign-existing';
      params = {};
      canonical = [pinned.origin, pinned.sourceProjectId, pinned.projectId, pinned.namespaceId, pinned.runnerId, pinned.tags];
    } else {
      throw Error('Unsupported target action; SSH relay and runner creation remain disabled');
    }
    entries.set(policy.ref, {
      actionId: policy.actionId, kind, run, reconcile, permission, params,
      effectKey: policy.actionId === assignAction ? sha(JSON.stringify([policy.origin, policy.projectId, policy.runnerId])) : null,
      summary: policy.actionId === diskAction ?
        { hostFingerprint: policy.hostFingerprint } : { projectId: policy.projectId, runnerId: policy.runnerId },
      binding: sha(JSON.stringify([1, policy.ref, policy.actionId, canonical])),
    });
  }
  return entries;
}

export function deployedCatalog(env) {
  const enableSsh = env.SSH_DIRECT === 'true';
  const enableAssign = env.RUNNER_ASSIGN === 'true';
  if (!enableSsh && !enableAssign) return new Map();
  if (!env.TARGETS_FILE) throw Error('Enabled executor requires a target policy file');
  return buildCatalog(JSON.parse(readFileSync(env.TARGETS_FILE, 'utf8')), { enableSsh, enableAssign });
}

export function mockCatalog(fixtures) {
  return new Map([...(fixtures ?? [])].map(([ref, run]) => [ref, {
    actionId: localAction, kind: 'synthetic', run: (material, context) => run(material, context.signal),
    permission: 'read-only', params: { volumeRef: 'root' }, binding: '',
  }]));
}
