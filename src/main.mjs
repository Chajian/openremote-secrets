import { existsSync, linkSync, mkdirSync, realpathSync, rmSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { randomUUID } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { configFromEnv } from './config.mjs';
import { awsProvider, guardProvider } from './kms.mjs';
import { backupDb, openDb, recoverRequests, servingLock } from './db.mjs';
import { freezeOwner, issueBootstrap } from './identity.mjs';
import { createApp } from './app.mjs';
import { CoreIntegration, readCoreSettings } from './core-integration.mjs';
import { deployedCatalog } from './executors/catalog.mjs';

process.umask(0o077);

function emit(entry) {
  process.stderr.write(JSON.stringify(entry) + '\n');
}

async function serve(config) {
  const unlock = servingLock(config.dbPath);
  let db;
  try {
    db = openDb(config);
    recoverRequests(db, Date.now());
    const kms = guardProvider(awsProvider(config));
    const executors = deployedCatalog(process.env);
    if (process.env.SSH_RELAY === 'true' || process.env.RUNNER_PROVISION === 'true') emit({ code: 'UNVERIFIED_EXECUTOR_DISABLED' });
    let integration;
    if (config.coreConfigPath) {
      try { integration = new CoreIntegration({ settings: readCoreSettings(config.coreConfigPath), db, config }); }
      catch { emit({ code: 'CORE_INTEGRATION_CONFIG_DISABLED' }); }
    }
    const { app, queue } = await createApp({ db, config, kms, executors, integration, log: emit });
    if (integration) await integration.listen(queue).catch(() => emit({ code: 'CORE_INTEGRATION_LISTENER_UNAVAILABLE' }));
    let closing;
    function close() {
      if (closing) return;
      closing = app.close().then(() => {
        integration?.close();
        db.close();
        unlock();
      }).catch(() => { emit({ code: 'SHUTDOWN_FAILURE' }); process.exitCode = 1; });
    }
    process.once('SIGTERM', close);
    process.once('SIGINT', close);
    await app.listen({ host: config.host, port: config.port });
    emit({ code: 'STARTED' });
  } catch (error) {
    db?.close();
    unlock();
    throw error;
  }
}

async function restore(config, sourcePath) {
  const unlock = servingLock(config.dbPath);
  const staging = config.dbPath + '.' + randomUUID() + '.restore';
  let source;
  try {
    if (existsSync(config.dbPath)) throw Error('Restore destination must be a new database path');
    source = new DatabaseSync(realpathSync(sourcePath), { readOnly: true });
    const check = source.prepare('SELECT environment, tenant_id, origin, key_id FROM deployment WHERE id=1').get();
    const expected = [config.environment, config.tenantId, config.origin, config.keyId];
    if (!check || Object.values(check).some((value, i) => value !== expected[i])) {
      throw Error('Backup deployment binding mismatch');
    }
    await backupDb(source, staging);
    const db = openDb({ ...config, dbPath: staging }, { existing: true });
    try {
      recoverRequests(db, Date.now(), true);
      db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
    } finally {
      db.close();
    }
    linkSync(staging, config.dbPath);
  } finally {
    source?.close();
    for (const suffix of ['', '-wal', '-shm']) rmSync(staging + suffix, { force: true });
    unlock();
  }
}

async function main(args) {
  const [command, parameter, ...extra] = args;
  if (!['serve', 'bootstrap', 'freeze-owner', 'backup', 'restore'].includes(command) || extra.length ||
      (['backup', 'restore'].includes(command) !== Boolean(parameter))) {
    throw Error('Usage: serve | bootstrap | freeze-owner | backup PATH | restore BACKUP');
  }
  const config = configFromEnv();
  mkdirSync(dirname(config.dbPath), { recursive: true, mode: 0o700 });
  if (command === 'serve') return serve(config);
  if (command === 'restore') return restore(config, parameter);
  if (command === 'bootstrap' && (!process.stdin.isTTY || !process.stdout.isTTY)) {
    throw Error('Bootstrap requires an interactive trusted console');
  }
  const db = openDb(config, { existing: command !== 'bootstrap' });
  try {
    if (command === 'bootstrap') {
      process.stdout.write('One-time code (expires in 10 minutes)\n' + issueBootstrap(db, Date.now()) + '\n');
    } else if (command === 'freeze-owner') {
      freezeOwner(db, Date.now());
      emit({ code: 'OWNER_FROZEN' });
    } else {
      const output = resolve(parameter);
      if (output === config.dbPath || existsSync(output)) throw Error('Backup destination must be a new file');
      await backupDb(db, output);
      emit({ code: 'BACKUP_CREATED' });
    }
  } finally {
    db.close();
  }
}

main(process.argv.slice(2)).catch(() => {
  // Process failures can include paths and SDK details. Emit only a fixed status.
  emit({ code: 'COMMAND_FAILED' });
  process.exitCode = 1;
});
