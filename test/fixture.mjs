import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes, randomUUID } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { RawAesKeyringNode, RawAesWrappingSuiteIdentifier } from '@aws-crypto/client-node';
import { openDb, recoverRequests, servingLock } from '../src/db.mjs';
import { createApp } from '../src/app.mjs';
import { envelopeProvider, guardProvider } from '../src/kms.mjs';

export function config(dir, origin = 'https://localhost:8443') {
  return {
    dbPath: join(dir, 'secrets.sqlite'),
    environment: 'test',
    tenantId: randomUUID(),
    origin,
    rpId: 'localhost',
    keyId: 'tests-only:fixture',
  };
}

export function ephemeralDir() {
  const dir = mkdtempSync(join(tmpdir(), 'ors-test-'));
  return { dir, remove: () => rmSync(dir, { recursive: true, force: true }) };
}

export function testProvider(keyId, masterKey = randomBytes(32)) {
  const keyring = new RawAesKeyringNode({
    keyName: keyId,
    keyNamespace: 'openremote-secrets-test',
    wrappingSuite: RawAesWrappingSuiteIdentifier.AES256_GCM_IV12_TAG16_NO_PADDING,
    unencryptedMasterKey: masterKey,
  });
  return envelopeProvider(keyring, keyId);
}

export function localCertificate(dir) {
  const key = join(dir, 'loopback.key');
  const cert = join(dir, 'loopback.pem');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
    '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1',
    '-keyout', key, '-out', cert], { stdio: 'ignore' });
  return { key: readFileSync(key), cert: readFileSync(cert) };
}

export async function fixtureService(testConfig, provider, options = {}) {
  const unlock = servingLock(testConfig.dbPath);
  const db = openDb(testConfig);
  recoverRequests(db, Date.now());
  const kms = guardProvider(provider, options.clock);
  const fixtures = new Map([['loopback', async value => {
    if (!value.toString().startsWith('synthetic.')) throw Error('Synthetic test data only');
    return { capacityBytes: 1024, usedBytes: 256 };
  }]]);
  const service = await createApp({ db, config: testConfig, kms, fixtures, ...options });
  return {
    ...service, db, kms,
    async close() {
      await service.app.close();
      db.close();
      unlock();
    },
  };
}
