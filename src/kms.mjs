import { buildClient, CommitmentPolicy, KmsKeyringNode } from '@aws-crypto/client-node';
import { KMS } from '@aws-sdk/client-kms';
import { fromInstanceMetadata } from '@aws-sdk/credential-providers';
import { NodeHttpHandler } from '@smithy/node-http-handler';
import { Agent } from 'node:https';
import { unavailable } from './common.mjs';

export function encryptionContext(config, ownerId, secretId, version) {
  return {
    app: 'openremote-secrets',
    env: config.environment,
    tenantId: config.tenantId,
    ownerId,
    secretId,
    version: String(version),
  };
}

export function envelopeProvider(keyring, keyId) {
  const { encrypt, decrypt } = buildClient({
    commitmentPolicy: CommitmentPolicy.REQUIRE_ENCRYPT_REQUIRE_DECRYPT,
    maxEncryptedDataKeys: 1,
  });
  return {
    keyId,
    async seal(cleartext, context) {
      const { result } = await encrypt(keyring, cleartext, { encryptionContext: context });
      return result;
    },
    async open(cipher, context) {
      if (cipher.byteLength > 65_536) throw Error('Ciphertext exceeds limit');
      const { plaintext, messageHeader } = await decrypt(keyring, Buffer.from(cipher));
      if (Object.entries(context).some(([name, value]) => messageHeader.encryptionContext[name] !== value)) {
        plaintext.fill(0);
        throw Error('Context mismatch');
      }
      return plaintext;
    },
  };
}

export function awsProvider(config) {
  const client = new KMS({
    region: config.region,
    maxAttempts: 1,
    ignoreConfiguredEndpointUrls: true,
    credentials: fromInstanceMetadata({ maxRetries: 0, timeout: 750, ec2MetadataV1Disabled: true }),
    requestHandler: new NodeHttpHandler({
      connectionTimeout: 750,
      requestTimeout: 2500,
      throwOnRequestTimeout: true,
      httpsAgent: new Agent({ keepAlive: true, maxSockets: 4 }),
    }),
    logger: { trace() {}, debug() {}, info() {}, warn() {}, error() {} },
  });
  const keyring = new KmsKeyringNode({
    generatorKeyId: config.keyId,
    clientProvider: region => {
      if (region !== config.region) throw Error('Unexpected KMS region');
      return client;
    },
  });
  return envelopeProvider(keyring, config.keyId);
}

export function guardProvider(provider, clock = Date.now) {
  let inflight = 0;
  let faults = 0;
  let retryAt = 0;
  let probing = false;
  let observedSuccess = false;
  async function operation(name, value, context) {
    const now = clock();
    if (inflight >= 4 || retryAt > now || probing) throw unavailable();
    const isProbe = retryAt !== 0;
    if (isProbe) probing = true;
    inflight++;
    try {
      const result = await provider[name](value, context);
      observedSuccess = true;
      if (!retryAt || isProbe) {
        faults = 0;
        retryAt = 0;
      }
      return result;
    } catch {
      if (isProbe || !retryAt && ++faults >= 3) retryAt = clock() + 30_000;
      throw unavailable();
    } finally {
      inflight--;
      if (isProbe) probing = false;
    }
  }
  return {
    keyId: provider.keyId,
    seal: (value, context) => operation('seal', value, context),
    open: (value, context) => operation('open', value, context),
    status: () => retryAt || faults ? 'degraded' : observedSuccess ? 'available' : 'unverified',
  };
}
