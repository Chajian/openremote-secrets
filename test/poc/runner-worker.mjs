import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { closeSync, constants, createReadStream, lstatSync, openSync, readdirSync, readFileSync } from 'node:fs';
import { request } from 'node:https';
import { isAbsolute, join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const binarySha = '1588776c9b2f342692077176dc2d581a78457eb268e247fa06f9176b4dfd9cfb';
const workerName = 'openremote-p12-fixture';
const hexHash = value => createHash('sha256').update(value).digest('hex');
const positive = value => Number.isSafeInteger(value) && value > 0;
const fail = () => new Error('Runner QA worker policy rejected');
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const systemIdPattern = /^[rs]_[A-Za-z0-9]{1,64}$/;
const tokenPattern = /^glrt-p12-fixture-[A-Za-z0-9_-]{32}$/;
const nextStage = { REGISTERING: 'REGISTERED', REGISTERED: 'UNREGISTERING', UNREGISTERING: 'REMOVED' };

function privatePath(path, directory = false) {
  const entry = lstatSync(path);
  if (entry.uid !== process.getuid() || (entry.mode & 0o077) !== 0 ||
      !(directory ? entry.isDirectory() : entry.isFile()) || !directory && entry.nlink !== 1) throw fail();
  return entry;
}

function privateFile(path, limit) {
  if (privatePath(path).size > limit) throw fail();
  return readFileSync(path);
}

export function openJournal(path) {
  const file = openSync(path, constants.O_CREAT | constants.O_RDWR | constants.O_NOFOLLOW, 0o600);
  closeSync(file);
  privatePath(path);
  const db = new DatabaseSync(path);
  db.exec(`PRAGMA busy_timeout=1000;
    PRAGMA journal_mode=DELETE;
    PRAGMA synchronous=FULL;
    CREATE TABLE IF NOT EXISTS worker_registration (
      slot INTEGER PRIMARY KEY CHECK(slot = 1), target TEXT NOT NULL, request_key TEXT NOT NULL,
      stage TEXT NOT NULL CHECK(stage IN ('REGISTERING', 'REGISTERED', 'UNREGISTERING', 'REMOVED')),
      manager_id INTEGER, system_id TEXT,
      CHECK((stage = 'REGISTERING' AND manager_id IS NULL AND system_id IS NULL) OR
            (stage <> 'REGISTERING' AND manager_id IS NOT NULL AND manager_id > 0 AND system_id IS NOT NULL))
    ) STRICT;`);
  const read = db.prepare('SELECT target, request_key, stage, manager_id, system_id FROM worker_registration WHERE slot=1');
  const reserve = db.prepare("INSERT INTO worker_registration VALUES (1, ?, ?, 'REGISTERING', NULL, NULL) ON CONFLICT(slot) DO NOTHING");
  const move = db.prepare('UPDATE worker_registration SET stage=?, manager_id=?, system_id=? WHERE slot=1 AND target=? AND request_key=? AND stage=?');
  return {
    read: () => read.get(),
    reserve: (target, key) => reserve.run(target, key).changes === 1,
    move: (entry, stage, manager) => nextStage[entry.stage] === stage &&
      move.run(stage, manager.id, manager.system_id, entry.target, entry.request_key, entry.stage).changes === 1,
    close: () => db.close(),
  };
}

async function checkBinary(binary) {
  const entry = privatePath(binary);
  if ((entry.mode & 0o700) !== 0o500 || entry.size > 150_000_000) throw fail();
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(binary)) hash.update(chunk);
  if (hash.digest('hex') !== binarySha) throw fail();
}

function readJson(origin, ca, path) {
  return new Promise((resolve, reject) => {
    const connection = request(origin + path, { ca, signal: AbortSignal.timeout(3500), agent: false }, response => {
      if (response.statusCode !== 200 || response.headers['content-type'] !== 'application/json') {
        response.resume(); reject(fail()); return;
      }
      const chunks = [];
      let length = 0;
      response.on('data', chunk => {
        length += chunk.length;
        if (length > 8192) { connection.destroy(); reject(fail()); }
        else chunks.push(chunk);
      });
      response.on('error', () => reject(fail()));
      response.on('aborted', () => reject(fail()));
      response.on('end', () => {
        try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); }
        catch { reject(fail()); }
      });
    });
    connection.on('error', () => reject(fail()));
    connection.end();
  });
}

function invoke(binary, home, args, input) {
  return new Promise(resolve => {
    const child = spawn(binary, args, {
      cwd: home, env: { HOME: home, PATH: '/usr/bin:/bin' }, stdio: ['pipe', 'ignore', 'ignore'],
      signal: AbortSignal.timeout(8000), killSignal: 'SIGKILL',
    });
    let failed = false;
    child.on('error', () => { failed = true; });
    child.stdin.on('error', () => { failed = true; });
    child.once('close', code => { input?.fill(0); resolve(!failed && code === 0); });
    child.stdin.end(input);
  });
}

export async function openRunnerWorker({ directory, binary, origin, certificate, certificateSha, projectId, runnerId }) {
  if (process.platform !== 'linux' || process.arch !== 'x64' || process.getuid() === 0 ||
      (process.umask() & 0o077) !== 0o077 ||
      readdirSync('/sys/class/net').sort().join(',') !== 'lo' ||
      ![directory, binary, certificate].every(isAbsolute) ||
      !/^https:\/\/127\.0\.0\.1:[0-9]{4,5}$/.test(origin) || new URL(origin).origin !== origin ||
      !positive(projectId) || !positive(runnerId)) throw fail();
  privatePath(directory, true);
  const ca = privateFile(certificate, 4096);
  if (hexHash(ca) !== certificateSha) throw fail();
  await checkBinary(binary);
  const config = join(directory, 'config.toml');
  const system = join(directory, '.runner_system_id');
  const target = hexHash(JSON.stringify([origin, certificateSha, projectId, runnerId]));
  const journal = openJournal(join(directory, 'worker.sqlite'));

  function optional(path, limit) {
    try { return privateFile(path, limit); }
    catch (error) { if (error.code === 'ENOENT') return null; throw error; }
  }

  function localManager() {
    const current = optional(config, 8192)?.toString('utf8');
    const systemId = optional(system, 128)?.toString('utf8').trim();
    if (!current || !systemIdPattern.test(systemId ?? '') ||
        (current.match(/^\[\[runners\]\]$/gm) ?? []).length !== 1 ||
        !current.includes('name = "' + workerName + '"') || !current.includes('url = "' + origin + '"') ||
        !current.includes('executor = "docker"') ||
        Number(/^\s*id = (\d+)$/m.exec(current)?.[1]) !== runnerId) return null;
    return systemId;
  }

  async function managers() {
    const path = '/api/v4/runners/' + runnerId;
    const [info, rows] = await Promise.all([readJson(origin, ca, path), readJson(origin, ca, path + '/managers')]);
    if (info?.id !== runnerId || info.runner_type !== 'project_type' || info.locked !== true || info.run_untagged !== false ||
        info.access_level !== 'ref_protected' || info.projects?.length !== 1 || info.projects[0]?.id !== projectId ||
        !Array.isArray(rows) || rows.length > 1 || rows.some(row => !positive(row?.id) || !systemIdPattern.test(row?.system_id))) throw fail();
    return rows;
  }

  function status(entry, key) {
    if (!entry) return 'NOT_STARTED';
    if (entry.target !== target || entry.request_key !== key) return 'TARGET_FROZEN';
    return ['REGISTERED', 'REMOVED'].includes(entry.stage) ? entry.stage : 'UNKNOWN';
  }

  function recorded(entry, key) {
    const value = status(entry, key);
    return ['REGISTERED', 'REMOVED'].includes(value) ? value + '_RECORDED' : value;
  }

  function configCleared() {
    const current = optional(config, 8192);
    return !current || !/^\s*(?:\[\[runners\]\]|token\s*=)/m.test(current.toString('utf8'));
  }

  async function reconcile(key) {
    const entry = journal.read();
    const previous = status(entry, key);
    if (previous === 'NOT_STARTED' || previous === 'TARGET_FROZEN') return previous;
    try {
      const rows = await managers();
      const local = localManager();
      if (entry.stage === 'REGISTERED' && rows[0]?.id === entry.manager_id &&
          rows[0].system_id === entry.system_id && local === entry.system_id) return 'REGISTERED';
      if (entry.stage === 'REMOVED' && rows.length === 0 && configCleared()) return 'REMOVED';
      if (entry.stage === 'REGISTERING' && local && rows[0]?.system_id === local &&
          journal.move(entry, 'REGISTERED', rows[0])) return 'REGISTERED';
      if (entry.stage === 'UNREGISTERING' && rows.length === 0 && configCleared() &&
          journal.move(entry, 'REMOVED', { id: entry.manager_id, system_id: entry.system_id })) return 'REMOVED';
    } catch { return 'UNKNOWN'; }
    return 'UNKNOWN';
  }

  return {
    async register(key, token) {
      if (!Buffer.isBuffer(token)) throw fail();
      try {
        if (!uuid.test(key) || !tokenPattern.test(token.toString('utf8'))) throw fail();
        const existing = journal.read();
        if (existing) return recorded(existing, key);
        if (optional(config, 8192) || optional(system, 128) || (await managers()).length !== 0) throw fail();
        if (!journal.reserve(target, key)) return recorded(journal.read(), key);
        const input = Buffer.concat([Buffer.from(origin + '\n'), token,
          Buffer.from('\n' + workerName + '\ndocker\nalpine:3.22\n')]);
        if (!await invoke(binary, directory, ['register', '--config', config, '--tls-ca-file', certificate], input) ||
            !await invoke(binary, directory, ['verify', '--config', config])) return 'UNKNOWN';
        return reconcile(key);
      } finally { token.fill(0); }
    },
    reconcile,
    async unregister(key) {
      const entry = journal.read();
      const previous = status(entry, key);
      if (previous !== 'REGISTERED') return recorded(entry, key);
      const [manager] = await managers();
      if (manager?.id !== entry.manager_id || manager.system_id !== entry.system_id || localManager() !== entry.system_id) throw fail();
      if (!journal.move(entry, 'UNREGISTERING', manager)) return recorded(journal.read(), key);
      if (!await invoke(binary, directory, ['unregister', '--config', config, '--name', workerName])) return 'UNKNOWN';
      return reconcile(key);
    },
    close: () => journal.close(),
  };
}
