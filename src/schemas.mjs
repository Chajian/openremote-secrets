import { idPattern, states } from './common.mjs';
import { actionIds } from './executors/catalog.mjs';
import { kinds } from './vault.mjs';

export const object = (properties, required = Object.keys(properties)) => ({
  type: 'object', properties, required, additionalProperties: false,
});
export const list = items => ({ type: 'array', items });
export const string = (minLength, maxLength, pattern) => ({
  type: 'string', minLength, maxLength, ...(pattern ? { pattern } : {}),
});
export const number = { type: 'integer', minimum: 0 };
export const boolean = { type: 'boolean' };
export const text = string(1, 200);
export const uuid = string(36, 36, idPattern);
export const idParam = object({ id: uuid });
export const factorId = string(1, 1024, '^[A-Za-z0-9_-]+$');
export const factorParam = object({ id: factorId });
export const alias = string(1, 48, "^[\\p{L}\\p{N}][\\p{L}\\p{N} ._()\\-]*$");
export const credentialKind = { type: 'string', enum: kinds };
export const fixture = string(1, 40, '^[a-z0-9-]+$');
export const nullable = schema => ({ anyOf: [schema, { type: 'null' }] });
export const secretValue = string(12, 8192);
export const version = { type: 'integer', minimum: 1, maximum: 2_147_483_647 };
export const base64url = max => string(1, max, '^[A-Za-z0-9_-]+$');
export const empty = object({});
export const idResponse = object({ id: uuid });
export const sessionInfo = object({ csrf: base64url(43), authenticated: boolean, setupRequired: boolean });
export const options = object({ challengeId: uuid, options: { type: 'object', additionalProperties: true } });
export const error = object({
  code: string(1, 50),
  correlationId: uuid,
  retryable: boolean,
  retryAfter: number,
}, ['code', 'correlationId', 'retryable']);
const credentialEnvelope = evidence => object({
  id: factorId,
  rawId: factorId,
  type: { type: 'string', const: 'public-key' },
  response: evidence,
  clientExtensionResults: object({ credProps: object({ rk: boolean }, []), appid: boolean }, []),
  authenticatorAttachment: { type: 'string', enum: ['platform', 'cross-platform'] },
}, ['id', 'rawId', 'type', 'response', 'clientExtensionResults']);
const attestation = credentialEnvelope(object({
  clientDataJSON: base64url(4096),
  attestationObject: base64url(16_384),
  authenticatorData: base64url(4096),
  publicKey: base64url(4096),
  publicKeyAlgorithm: { type: 'integer' },
  transports: { type: 'array', maxItems: 12, items: string(1, 32, '^[a-z-]+$') },
}, ['clientDataJSON', 'attestationObject']));
const assertion = credentialEnvelope(object({
  clientDataJSON: base64url(4096),
  authenticatorData: base64url(4096),
  signature: base64url(2048),
  userHandle: base64url(1024),
}, ['clientDataJSON', 'authenticatorData', 'signature']));
export const register = object({ challengeId: uuid, credential: attestation });
export const authenticate = object({ challengeId: uuid, credential: assertion });
export const versionResponse = object({ id: uuid, version });
export const secret = object({
  id: uuid, alias, kind: credentialKind, version, status: { type: 'string', enum: ['ACTIVE', 'DISABLED', 'REVOKED'] },
  createdAt: number, lastUsedAt: nullable(number),
});
export const step = { type: 'string', enum: [
  'target-add', 'secret-add', 'secret-rotate', 'secret-disable', 'secret-revoke', 'secret-delete',
  'factor-add', 'factor-disable',
] };
export const stepup = object({ operation: step, objectId: string(1, 1024) }, ['operation']);
export const stepPayload = entries => object({ ...entries, proof: authenticate });
export const requestParams = { anyOf: [object({ volumeRef: { type: 'string', const: 'root' } }), empty] };
export const actionId = { type: 'string', enum: actionIds };
export const target = object({ id: uuid, alias, fixture, secretId: uuid });
export const action = object({
  actionId, targetRef: uuid, alias, params: requestParams,
});
export const request = object({
  id: uuid, actionId, targetRef: uuid, targetAlias: alias, version,
  client: text, params: requestParams, source: { type: 'string', enum: ['local', 'core'] },
  permission: { type: 'string', enum: ['read-only', 'assign-existing'] },
  targetPolicy: object({ hostFingerprint: text, projectId: number, sourceProjectId: number, runnerId: number }, []),
  maxUses: { type: 'integer', const: 1 },
  expiresAt: number, createdAt: number, state: { type: 'string', enum: states }, reasonCode: nullable(text),
  result: nullable({ anyOf: [
    object({ capacityBytes: number, usedBytes: number, availableBytes: number }),
    object({ projectId: number, runnerId: number, relation: { type: 'string', enum: ['ALREADY_PRESENT', 'ASSIGNED', 'CONFIRMED_PRESENT'] } }),
  ] }),
});
export const auditEvent = object({
  recordedAt: number, event: text, objectId: nullable(uuid), action: nullable(text),
  targetRef: nullable(uuid), outcome: text,
});
