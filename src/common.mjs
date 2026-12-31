import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';

export const minute = 60_000;
export const localClient = 'secrets.web.v1';
export const localAction = 'mock.disk.v1';
export const idPattern = '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$';
export const states = [
  'PENDING', 'APPROVED', 'CLAIMED', 'RUNNING', 'SUCCEEDED', 'DENIED',
  'CANCELLED', 'CANCEL_REQUESTED', 'EXPIRED', 'FAILED', 'UNKNOWN',
];
export class Fault extends Error {
  constructor(status, code, retryable = false) {
    super(code);
    this.status = status;
    this.code = code;
    this.retryable = retryable;
  }
}
export const unauthorized = () => new Fault(401, 'AUTH_REQUIRED');
export const forbidden = () => new Fault(403, 'FORBIDDEN');
export const notFound = () => new Fault(404, 'NOT_FOUND');
export const conflict = () => new Fault(409, 'STATE_CONFLICT');
export const expired = () => new Fault(410, 'AUTHORIZATION_EXPIRED');
export const invalid = () => new Fault(400, 'INVALID_INPUT');
export const overloaded = () => new Fault(429, 'RATE_LIMIT', true);
export const unavailable = () => new Fault(503, 'DEPENDENCY_UNAVAILABLE', true);
export const opaqueToken = () => randomBytes(32).toString('base64url');
export const sha = input => createHash('sha256').update(input).digest('hex');

export function equalString(left, right) {
  const a = Buffer.from(left ?? '');
  const b = Buffer.from(right ?? '');
  return a.length === b.length && timingSafeEqual(a, b);
}
