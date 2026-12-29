// Temporary credentials for one loopback run. No private keys are committed.
import { execFileSync } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

export function identities(hybrid) {
  const dir = mkdtempSync(join(tmpdir(), 'mtls-fixtures-'));
  const load = name => readFileSync(join(dir, name));
  const run = (...args) => execFileSync('openssl', args, {
    cwd: dir, stdio: ['ignore', 'ignore', 'pipe']
  });
  const algorithm = hybrid ? ['ML-DSA-65'] : ['ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1'];
  const common = ['-newkey', ...algorithm, '-noenc', '-keyout', 'temp.key'];
  try {
    run('req', '-x509', ...common, '-days', '1', '-subj', '/CN=Lab authority',
        '-out', 'root.crt', '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0',
        '-addext', 'keyUsage=critical,keyCertSign,cRLSign');
    writeFileSync(join(dir, 'root.key'), load('temp.key'), { mode: 0o600 });
    const output = { ca: load('root.crt') };
    let serial = 10;
    for (const name of ['server', 'member', 'guest']) {
      const isServer = name === 'server';
      run('req', '-new', ...common, '-subj', '/CN=' + name, '-out', 'temp.csr');
      writeFileSync(join(dir, 'leaf.ext'), [
        'basicConstraints=critical,CA:FALSE', 'keyUsage=critical,digitalSignature',
        'extendedKeyUsage=' + (isServer ? 'serverAuth' : 'clientAuth'),
        isServer ? 'subjectAltName=DNS:service.test' : ''
      ].join('\n'));
      run('x509', '-req', '-in', 'temp.csr', '-CA', 'root.crt', '-CAkey', 'root.key',
          '-days', '1', '-set_serial', String(serial++), '-extfile', 'leaf.ext', '-out', 'leaf.crt');
      const cert = load('leaf.crt');
      output[name] = { key: load('temp.key'), cert, id: new X509Certificate(cert).fingerprint256 };
    }
    return output;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
