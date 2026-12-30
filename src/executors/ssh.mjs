import { createHash, createPrivateKey, timingSafeEqual } from 'node:crypto';
import ssh2 from 'ssh2';
import { Fault } from '../common.mjs';

const { Client, utils } = ssh2;
const command = 'LC_ALL=C df -Pk /';
const limit = 8192;
const failed = () => new Fault(503, 'SSH_QUERY_FAILED');

export function parseSshCredential(value) {
  if (/^-----BEGIN PRIVATE KEY-----/.test(value)) {
    const key = createPrivateKey(value);
    if (key.asymmetricKeyType === 'rsa') return key.export({ type: 'pkcs1', format: 'pem' });
    if (key.asymmetricKeyType === 'ec') return key.export({ type: 'sec1', format: 'pem' });
    throw Error('Unsupported PKCS#8 SSH identity; use unencrypted OpenSSH format');
  }
  if (!/^-----BEGIN OPENSSH PRIVATE KEY-----/.test(value)) throw Error('Unencrypted OpenSSH private key required');
  const parsed = utils.parseKey(value);
  if (parsed instanceof Error || Array.isArray(parsed) || !parsed.isPrivateKey() ||
      !['ssh-ed25519', 'ssh-rsa', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521'].includes(parsed.type)) {
    throw Error('Unsupported SSH identity');
  }
  return value;
}

function diskNumbers(stdout) {
  const lines = stdout.trimEnd().split(/\r?\n/);
  if (lines.length !== 2 || !/^Filesystem[ \t]+1024-blocks[ \t]+Used[ \t]+Available[ \t]+Capacity[ \t]+Mounted on$/.test(lines[0])) {
    throw failed();
  }
  const sample = /^\S+[ \t]+(\d{1,15})[ \t]+(\d{1,15})[ \t]+(\d{1,15})[ \t]+\d{1,3}%[ \t]+\/$/.exec(lines[1]);
  if (!sample) throw failed();
  const [capacityBytes, usedBytes, availableBytes] = sample.slice(1).map(value => Number(value) * 1024);
  if (![capacityBytes, usedBytes, availableBytes].every(Number.isSafeInteger) || capacityBytes <= 0 ||
      usedBytes + availableBytes > capacityBytes) throw failed();
  return { capacityBytes, usedBytes, availableBytes };
}

export function queryDisk(policy, material, { signal }) {
  const expected = Buffer.from(policy.hostFingerprint.slice(7), 'base64');
  let privateKey;
  try {
    privateKey = parseSshCredential(material);
  } catch {
    return Promise.reject(new Fault(409, 'CREDENTIAL_FORMAT_UNSUPPORTED'));
  }
  return new Promise((resolve, reject) => {
    const client = new Client();
    let settled = false;
    function finish(error, result) {
      if (settled) return;
      settled = true;
      signal.removeEventListener('abort', abort);
      client.destroy();
      if (error) reject(error);
      else resolve(result);
    }
    function abort() { finish(failed()); }
    if (signal.aborted) return abort();
    signal.addEventListener('abort', abort, { once: true });
    client.on('error', abort).once('close', abort);
    client.once('ready', () => {
      client.exec(command, { pty: false, x11: false, agentForward: false }, (error, stream) => {
        if (error) return abort();
        let bytes = 0;
        let stderr = false;
        const stdout = [];
        stream.on('error', abort);
        stream.on('data', chunk => {
          bytes += chunk.length;
          if (bytes > limit) return abort();
          stdout.push(chunk);
        });
        stream.stderr.on('data', chunk => {
          bytes += chunk.length;
          stderr = true;
          if (bytes > limit) abort();
        });
        stream.once('close', (code, exitSignal) => {
          if (code !== 0 || exitSignal || stderr) return abort();
          try {
            finish(null, diskNumbers(Buffer.concat(stdout).toString('utf8')));
          } catch {
            abort();
          }
        });
      });
    });
    try {
      client.connect({
        host: policy.address, port: policy.port, username: policy.username, privateKey,
        readyTimeout: 5_000,
        hostVerifier: key => {
          const pin = createHash('sha256').update(key).digest();
          return expected.length === pin.length && timingSafeEqual(pin, expected);
        },
      });
    } catch {
      abort();
    }
  });
}
