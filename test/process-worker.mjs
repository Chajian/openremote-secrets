import { openDb, servingLock } from '../src/db.mjs';
import { RequestQueue } from '../src/requests.mjs';

process.once('message', async config => {
  servingLock(config.dbPath);
  const db = openDb(config, { existing: true });
  const heldAction = async () => {
    process.send('running');
    await new Promise(() => {});
  };
  const queue = new RequestQueue({
    db, config,
    kms: { keyId: config.keyId, open: async () => Buffer.from('synthetic.fixture-process') },
    clock: Date.now,
    fixtures: new Map([['loopback', heldAction]]),
  });
  // The IPC channel keeps the fixture process open while the action is interrupted.
  process.on('message', () => {});
  await queue.tick();
});
