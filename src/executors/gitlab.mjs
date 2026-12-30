import https from 'node:https';
import { Fault } from '../common.mjs';

const byteLimit = 65_536;
const pagedLimit = 5;
const failed = () => new Fault(503, 'GITLAB_QUERY_FAILED');
const forbidden = () => new Fault(403, 'GITLAB_POLICY_REJECTED');

function jsonRequest(policy, material, signal, path, method = 'GET', payload) {
  return new Promise((resolve, reject) => {
    const encoded = payload === undefined ? null : new URLSearchParams(payload).toString();
    const origin = new URL(policy.origin);
    const request = https.request(new URL('/api/v4/' + path, origin), {
      method,
      agent: false,
      ca: policy.ca,
      rejectUnauthorized: true,
      signal,
      headers: {
        Accept: 'application/json',
        'Private-Token': material.toString('utf8'),
        ...(encoded ? { 'Content-Type': 'application/x-www-form-urlencoded', 'Content-Length': Buffer.byteLength(encoded) } : {}),
      },
    }, response => {
      let bytes = 0;
      const chunks = [];
      response.on('data', chunk => {
        bytes += chunk.length;
        if (bytes > byteLimit) {
          reject(failed());
          request.destroy();
        } else chunks.push(chunk);
      });
      response.on('error', () => reject(failed()));
      response.on('aborted', () => reject(failed()));
      response.on('end', () => {
        try {
          const type = response.headers['content-type']?.split(';')[0];
          const body = bytes && type === 'application/json' ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : null;
          resolve({ status: response.statusCode, nextPage: response.headers['x-next-page'], body });
        } catch {
          reject(failed());
        }
      });
    });
    request.setTimeout(4000, () => request.destroy());
    request.on('error', () => reject(failed()));
    request.end(encoded ?? undefined);
  });
}

async function get(policy, material, signal, path) {
  const response = await jsonRequest(policy, material, signal, path);
  if (response.status !== 200 || response.body === null) throw failed();
  return response;
}

async function relation(policy, material, signal, projectId) {
  for (let page = 1; page <= pagedLimit; page++) {
    const response = await get(policy, material, signal, 'projects/' + projectId + '/runners?per_page=100&page=' + page);
    if (!Array.isArray(response.body) || response.body.length > 100) throw failed();
    if (response.body.some(item => item?.id === policy.runnerId && item.runner_type === 'project_type')) return true;
    if (!response.nextPage && response.body.length < 100) return false;
    if (response.nextPage !== String(page + 1)) throw failed();
  }
  throw failed();
}

async function verifyPolicy(policy, material, signal) {
  const [source, target, runner] = await Promise.all([
    get(policy, material, signal, 'projects/' + policy.sourceProjectId),
    get(policy, material, signal, 'projects/' + policy.projectId),
    get(policy, material, signal, 'runners/' + policy.runnerId),
  ]);
  for (const [project, id] of [[source.body, policy.sourceProjectId], [target.body, policy.projectId]]) {
    if (project?.id !== id || project.namespace?.id !== policy.namespaceId ||
        project.visibility !== 'private' || project.archived !== false) throw forbidden();
  }
  const info = runner.body;
  const projects = Array.isArray(info?.projects) ? info.projects : [];
  if (info?.id !== policy.runnerId || info.runner_type !== 'project_type' || info.locked !== false ||
      info.access_level !== 'ref_protected' || info.run_untagged !== false ||
      !Array.isArray(info.tag_list) || JSON.stringify([...info.tag_list].sort()) !== JSON.stringify(policy.tags) ||
      !projects.some(project => project?.id === policy.sourceProjectId) ||
      projects.some(project => ![policy.sourceProjectId, policy.projectId].includes(project?.id))) {
    throw forbidden();
  }
  if (!await relation(policy, material, signal, policy.sourceProjectId)) throw forbidden();
}

function result(policy, relationStatus) {
  return { projectId: policy.projectId, runnerId: policy.runnerId, relation: relationStatus };
}

export async function assignRunner(policy, material, { signal, beforeWrite, confirmWrite }) {
  await verifyPolicy(policy, material, signal);
  if (await relation(policy, material, signal, policy.projectId)) return result(policy, 'ALREADY_PRESENT');
  // The caller must persist the write intent and recheck the original authorization immediately before the request.
  await beforeWrite();
  const response = await jsonRequest(policy, material, signal, 'projects/' + policy.projectId + '/runners',
    'POST', { runner_id: policy.runnerId });
  if (response.status !== 201 || response.body?.id !== policy.runnerId ||
      !await relation(policy, material, signal, policy.projectId)) throw failed();
  await confirmWrite();
  return result(policy, 'ASSIGNED');
}

export async function reconcileRunner(policy, material, { signal }) {
  await verifyPolicy(policy, material, signal);
  return await relation(policy, material, signal, policy.projectId) ? result(policy, 'CONFIRMED_PRESENT') : null;
}
