import { isAbsolute, resolve } from 'node:path';
import { isIP } from 'node:net';

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const keyArn = /^arn:(aws|aws-us-gov|aws-cn):kms:([a-z0-9-]+):[0-9]{12}:key\/(mrk-[0-9a-f]{32}|[0-9a-f-]{36})$/;

export function configFromEnv(env = process.env) {
  const mode = env.SECRETS_MODE ?? 'standalone';
  if (!['standalone', 'integrated'].includes(mode) || mode === 'integrated' && !env.CORE_CONFIG) {
    throw Error('Integrated mode requires explicit Core configuration');
  }
  if (env.KMS_PROVIDER && env.KMS_PROVIDER !== 'aws') {
    throw Error('The service requires the AWS KMS provider');
  }
  if (['AWS_ENDPOINT_URL', 'AWS_ENDPOINT_URL_KMS', 'AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY',
    'AWS_SESSION_TOKEN', 'AWS_PROFILE', 'AWS_SHARED_CREDENTIALS_FILE', 'AWS_CONFIG_FILE',
    'AWS_EC2_METADATA_SERVICE_ENDPOINT'].some(name => env[name])) {
    throw Error('Use the dedicated workload role; static credentials, profiles and KMS overrides are disabled');
  }
  let origin;
  try {
    origin = new URL(env.PUBLIC_ORIGIN);
  } catch {
    throw Error('Set PUBLIC_ORIGIN to the dedicated HTTPS origin');
  }
  if (origin.protocol !== 'https:' || origin.origin !== env.PUBLIC_ORIGIN ||
      origin.username || origin.password || isIP(origin.hostname) ||
      !origin.hostname.includes('.')) {
    throw Error('Set PUBLIC_ORIGIN to a dedicated HTTPS domain without a path');
  }
  const environment = env.SECRETS_ENV;
  const tenantId = env.TENANT_ID;
  if (!['qa', 'prod'].includes(environment) || !uuid.test(tenantId ?? '')) {
    throw Error('Set SECRETS_ENV and a stable TENANT_ID');
  }
  const keyId = env.KMS_KEY_ARN;
  const region = env.AWS_REGION;
  if (!region || keyArn.exec(keyId ?? '')?.[2] !== region) {
    throw Error('Set the full KMS key ARN for AWS_REGION');
  }
  if (!env.DB_PATH || !isAbsolute(env.DB_PATH)) throw Error('Set an absolute DB_PATH');
  const port = Number(env.PORT ?? 8080);
  if (!Number.isSafeInteger(port) || port < 1 || port > 65535) throw Error('Invalid PORT');
  return {
    mode,
    coreConfigPath: mode === 'integrated' ? env.CORE_CONFIG : undefined,
    origin: origin.origin,
    rpId: origin.hostname,
    environment,
    tenantId,
    keyId,
    region,
    dbPath: resolve(env.DB_PATH),
    port,
    host: env.HOST ?? '127.0.0.1',
  };
}
