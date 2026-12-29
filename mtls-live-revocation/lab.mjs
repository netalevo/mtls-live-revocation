import { once } from 'node:events';
import https from 'node:https';
import { identities } from './fixtures.mjs';

export class Policy {
  #members = new Map();
  available = true;
  grant(id, until) {
    if (!id || !Number.isSafeInteger(until)) throw new TypeError('Expected identity and expiry');
    this.#members.set(id, until);
  }
  revoke(id) { this.#members.delete(id); }
  permits(id, now) {
    const until = this.#members.get(id);
    return this.available && until !== undefined && now < until;
  }
}

export async function start({ hybrid = false, clock = Date.now } = {}) {
  const ids = identities(hybrid);
  const policy = new Policy();
  const common = {
    ca: ids.ca, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3',
    ecdhCurve: hybrid ? 'X25519MLKEM768' : 'prime256v1',
    sigalgs: hybrid ? 'mldsa65' : 'ecdsa_secp256r1_sha256',
    ciphers: 'TLS_AES_256_GCM_SHA384', rejectUnauthorized: true
  };
  const clients = new Set();
  const connectionIds = new WeakMap();
  let connections = 0;
  let protectedReads = 0;
  const server = https.createServer({
    ...common, key: ids.server.key, cert: ids.server.cert, requestCert: true
  }, (req, res) => {
    const socket = req.socket;
    if (!connectionIds.has(socket)) connectionIds.set(socket, ++connections);
    const peer = socket.getPeerX509Certificate();
    const now = clock();
    // The TLS identity persists. Its grant may have changed since the previous GET.
    const allowed = socket.authorized && peer && now < peer.validToDate.getTime()
      && policy.permits(peer.fingerprint256, now);
    const headers = { 'cache-control': 'no-store', 'x-demo-connection': connectionIds.get(socket) };
    if (!allowed) {
      res.writeHead(403, { ...headers, connection: 'close' });
      return res.end();
    }
    if (req.method !== 'GET' || req.url !== '/sample') {
      res.writeHead(404, headers);
      return res.end();
    }
    protectedReads++;
    res.writeHead(200, headers);
    res.end('synthetic sample');
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');

  function client(name) {
    const pair = name === 'none' ? {} : ids[name];
    const agent = new https.Agent({ keepAlive: true, maxSockets: 1, maxCachedSessions: 0 });
    clients.add(agent);
    return (path = '/sample') => new Promise((resolve, reject) => {
      const req = https.get({
        ...common, key: pair.key, cert: pair.cert, agent,
        hostname: '127.0.0.1', servername: 'service.test', port: server.address().port, path
      }, res => {
        const { name: group } = res.socket.getEphemeralKeyInfo();
        const keyType = res.socket.getPeerX509Certificate().publicKey.asymmetricKeyType;
        const connection = Number(res.headers['x-demo-connection']);
        let body = '';
        res.on('data', data => { body += data; });
        res.on('error', reject);
        res.on('end', () => resolve({
          status: res.statusCode, connection, reused: req.reusedSocket, body, group, keyType
        }));
      });
      req.on('error', reject);
      req.setTimeout(3000, () => req.destroy(new Error('Timeout')));
    });
  }
  return {
    policy, member: ids.member.id, client, reads: () => protectedReads,
    async close() {
      for (const agent of clients) agent.destroy();
      await new Promise(resolve => server.close(resolve));
    }
  };
}
