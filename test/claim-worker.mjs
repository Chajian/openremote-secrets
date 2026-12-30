import { parentPort, workerData } from 'node:worker_threads';
import { openDb } from '../src/db.mjs';
import { RequestQueue } from '../src/requests.mjs';

const db = openDb(workerData.config, { existing: true });
try {
  const queue = new RequestQueue({ db, config: workerData.config, clock: Date.now, fixtures: new Map([['loopback', true]]) });
  const barrier = new Int32Array(workerData.barrier);
  Atomics.add(barrier, 0, 1);
  parentPort.postMessage('ready');
  Atomics.wait(barrier, 1, 0);
  let claimed = 0;
  for (let i = 0; i < workerData.count; i++) {
    if (queue.claim()) claimed++;
  }
  parentPort.postMessage({ claimed });
} finally {
  db.close();
}
