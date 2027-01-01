// SAVAGE VPN — VLESS over WebSocket server for Cloudflare Pages (advanced mode).
//
// Deploy: upload this file as `_worker.js` at the root of a Pages project
// (direct upload zip, or `wrangler pages deploy`). Pages runs it as a Worker
// in front of the project's static assets; there are no assets, so every
// request lands here.
//
//   GET /                       -> "SAVAGE VPN OK" (health check)
//   WebSocket upgrade (any path, clients use /)
//                               -> VLESS session (TCP, plus UDP DNS only)
//
// Client config (host savage-vpn.pages.dev, port 443, TLS, WS, path /):
//   vless://<UUID>@savage-vpn.pages.dev:443?encryption=none&security=tls
//     &type=ws&host=savage-vpn.pages.dev&sni=savage-vpn.pages.dev&path=%2F
//
// Notes / platform limits:
// - Outbound TCP uses connect() from cloudflare:sockets. Cloudflare blocks
//   outbound sockets to Cloudflare IP ranges and to port 25.
// - UDP is supported for DNS only (destination port 53), resolved over
//   DNS-over-HTTPS, because Workers has no outbound UDP socket API.
// - The parser helpers are exported so the Node unit test can import them;
//   the default export below is the Worker entrypoint Pages uses.

import { connect } from 'cloudflare:sockets';

const UUID = 'a3f7c91d-4e2b-4a8f-9c3d-1e5b7a9f02d4';

const COMMAND_TCP = 1;
const COMMAND_UDP = 2;

const ADDRESS_IPV4 = 1;
const ADDRESS_DOMAIN = 2;
const ADDRESS_IPV6 = 3;

// A VLESS request header is at most ~600 bytes (255 addon + 255 domain).
// Anything larger without a complete header is not a VLESS client.
const MAX_HEADER_BYTES = 4096;

const DOH_URL = 'https://cloudflare-dns.com/dns-query';

// ---------------------------------------------------------------------------
// Pure helpers (exported for the Node unit test)
// ---------------------------------------------------------------------------

export function uuidToBytes(uuid) {
  const hex = String(uuid).replace(/-/g, '');
  if (!/^[0-9a-fA-F]{32}$/.test(hex)) {
    throw new Error(`invalid UUID: ${uuid}`);
  }
  const bytes = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

const UUID_BYTES = uuidToBytes(UUID);

/**
 * Parse a VLESS request header from the start of `input`.
 *
 * Wire format:
 *   version(1) | uuid(16) | addonLength(1) | addon(addonLength) |
 *   command(1) | port(2, big-endian) | addressType(1) | address | payload...
 *   address: type 1 = IPv4(4), type 2 = domain(len(1) + bytes),
 *            type 3 = IPv6(16)
 *
 * Returns one of:
 *   { ok: true, version, command, port, address, addressType,
 *     headerLength, payload }   payload = bytes after the header (may be empty)
 *   { ok: false, incomplete: true, error }   need more bytes, keep buffering
 *   { ok: false, incomplete: false, error }  definitively not a valid header
 */
export function parseVlessHeader(input, expectedUuid = UUID) {
  const buf = input instanceof Uint8Array ? input : new Uint8Array(input);
  const incomplete = (error) => ({ ok: false, incomplete: true, error });
  const invalid = (error) => ({ ok: false, incomplete: false, error });

  if (buf.length < 1) return incomplete('empty buffer');

  const version = buf[0];
  if (version !== 0) return invalid(`unsupported VLESS version: ${version}`);

  // version(1) + uuid(16) + addonLength(1)
  if (buf.length < 18) return incomplete('header shorter than 18 bytes');

  const expected = expectedUuid === UUID ? UUID_BYTES : uuidToBytes(expectedUuid);
  let uuidMatches = true;
  for (let i = 0; i < 16; i++) {
    if (buf[1 + i] !== expected[i]) uuidMatches = false;
  }
  if (!uuidMatches) return invalid('UUID mismatch');

  const addonLength = buf[17];
  // command(1) + port(2) + addressType(1) follow the addon bytes.
  const addressTypeOffset = 18 + addonLength + 3;
  if (buf.length < addressTypeOffset + 1) {
    return incomplete('header truncated before address type');
  }

  const command = buf[18 + addonLength];
  if (command !== COMMAND_TCP && command !== COMMAND_UDP) {
    return invalid(`unsupported command: ${command}`);
  }

  const portOffset = 18 + addonLength + 1;
  const port = (buf[portOffset] << 8) | buf[portOffset + 1];
  if (port === 0) return invalid('destination port is 0');

  const addressType = buf[addressTypeOffset];
  const addressOffset = addressTypeOffset + 1;
  let address;
  let headerLength;

  if (addressType === ADDRESS_IPV4) {
    if (buf.length < addressOffset + 4) return incomplete('truncated IPv4 address');
    address = `${buf[addressOffset]}.${buf[addressOffset + 1]}.` +
      `${buf[addressOffset + 2]}.${buf[addressOffset + 3]}`;
    headerLength = addressOffset + 4;
  } else if (addressType === ADDRESS_DOMAIN) {
    if (buf.length < addressOffset + 1) return incomplete('truncated domain length');
    const domainLength = buf[addressOffset];
    if (domainLength === 0) return invalid('empty domain');
    if (buf.length < addressOffset + 1 + domainLength) {
      return incomplete('truncated domain');
    }
    address = new TextDecoder().decode(
      buf.subarray(addressOffset + 1, addressOffset + 1 + domainLength),
    );
    if (/[\s\x00-\x1f\x7f]/.test(address)) return invalid('invalid domain');
    headerLength = addressOffset + 1 + domainLength;
  } else if (addressType === ADDRESS_IPV6) {
    if (buf.length < addressOffset + 16) return incomplete('truncated IPv6 address');
    const groups = [];
    for (let i = 0; i < 16; i += 2) {
      groups.push(((buf[addressOffset + i] << 8) | buf[addressOffset + i + 1]).toString(16));
    }
    address = groups.join(':');
    headerLength = addressOffset + 16;
  } else {
    return invalid(`unsupported address type: ${addressType}`);
  }

  return {
    ok: true,
    version,
    command,
    port,
    address,
    addressType,
    headerLength,
    payload: buf.subarray(headerLength),
  };
}

/** VLESS response header: version(1) + addonLength(1) = 0. */
export function buildVlessResponseHeader(version = 0) {
  return new Uint8Array([version, 0]);
}

/**
 * Decode WebSocket early data from the Sec-WebSocket-Protocol header.
 * Clients send the first chunk (usually the whole VLESS header + payload)
 * base64url-encoded without padding. Returns null for empty/invalid input.
 */
export function decodeEarlyData(headerValue) {
  if (!headerValue) return null;
  const value = String(headerValue).trim();
  if (!/^[A-Za-z0-9_-]+={0,2}$/.test(value)) return null;
  let base64 = value.replace(/-/g, '+').replace(/_/g, '/');
  while (base64.length % 4 !== 0) base64 += '=';
  try {
    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes.length > 0 ? bytes : null;
  } catch {
    return null;
  }
}

function concatBytes(a, b) {
  if (a.length === 0) return b;
  if (b.length === 0) return a;
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

// ---------------------------------------------------------------------------
// WebSocket session
// ---------------------------------------------------------------------------

async function runSession(server, earlyData) {
  let closed = false;
  let headerBuffer = new Uint8Array(0);
  let session = null; // { kind: 'tcp', socket, writer } | { kind: 'udp', buffer }

  const closeWs = (code = 1000, reason = '') => {
    if (closed) return;
    closed = true;
    try {
      server.close(code, reason);
    } catch {
      // already closed by the peer
    }
  };

  const send = (bytes) => {
    if (closed) return false;
    try {
      server.send(bytes);
      return true;
    } catch {
      closeWs(1011, 'send failed');
      return false;
    }
  };

  const closeRemote = () => {
    if (session?.kind === 'tcp') {
      try {
        session.socket.close();
      } catch {
        // ignore
      }
    }
  };

  server.addEventListener('close', () => {
    closed = true;
    closeRemote();
  });
  server.addEventListener('error', () => {
    closed = true;
    closeRemote();
  });

  async function startTcp(header) {
    const socket = connect({ hostname: header.address, port: header.port });
    const writer = socket.writable.getWriter();
    session = { kind: 'tcp', socket, writer };

    // Queue the first payload chunk right away; the write completes once the
    // TCP connection is established.
    if (header.payload.length > 0) {
      await writer.write(header.payload);
    }
    // Only tell the client the session is up once the dial actually worked.
    await socket.opened;
    if (closed) {
      closeRemote();
      return;
    }
    send(buildVlessResponseHeader(header.version));

    // Remote -> WebSocket pump (runs beside the inbound chain).
    (async () => {
      const reader = socket.readable.getReader();
      try {
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          if (value && value.length > 0 && !send(value)) break;
        }
        closeWs(1000, 'remote closed');
      } catch {
        closeWs(1011, 'remote read failed');
      } finally {
        try {
          reader.releaseLock();
        } catch {
          // ignore
        }
      }
    })();
  }

  async function handleUdpChunk(chunk) {
    // UDP payloads are length-prefixed packets: len(2, big-endian) + data.
    // Packets may be split or batched across WebSocket messages.
    session.buffer = concatBytes(session.buffer, chunk);
    for (;;) {
      if (session.buffer.length < 2) return;
      const packetLength = (session.buffer[0] << 8) | session.buffer[1];
      if (session.buffer.length < 2 + packetLength) return;
      const packet = session.buffer.subarray(2, 2 + packetLength);
      session.buffer = session.buffer.subarray(2 + packetLength);
      if (packetLength === 0) continue;

      const dohResponse = await fetch(DOH_URL, {
        method: 'POST',
        headers: {
          'content-type': 'application/dns-message',
          accept: 'application/dns-message',
        },
        body: packet,
      });
      if (!dohResponse.ok) {
        throw new Error(`DoH query failed: HTTP ${dohResponse.status}`);
      }
      const answer = new Uint8Array(await dohResponse.arrayBuffer());
      const framed = new Uint8Array(2 + answer.length);
      framed[0] = (answer.length >> 8) & 0xff;
      framed[1] = answer.length & 0xff;
      framed.set(answer, 2);
      if (!send(framed)) return;
    }
  }

  async function processChunk(chunk) {
    if (closed) return;

    if (!session) {
      headerBuffer = concatBytes(headerBuffer, chunk);
      if (headerBuffer.length > MAX_HEADER_BYTES) {
        closeWs(1008, 'header too large');
        return;
      }
      const header = parseVlessHeader(headerBuffer);
      if (!header.ok) {
        if (header.incomplete) return; // wait for the rest of the header
        closeWs(1008, header.error);
        return;
      }
      headerBuffer = new Uint8Array(0);

      if (header.command === COMMAND_TCP) {
        await startTcp(header);
      } else {
        // UDP: DNS only, via DoH. Anything else is rejected.
        if (header.port !== 53) {
          closeWs(1008, 'UDP is only supported for DNS (port 53)');
          return;
        }
        session = { kind: 'udp', buffer: new Uint8Array(0) };
        send(buildVlessResponseHeader(header.version));
        if (header.payload.length > 0) await handleUdpChunk(header.payload);
      }
      return;
    }

    if (session.kind === 'tcp') {
      await session.writer.write(chunk);
    } else {
      await handleUdpChunk(chunk);
    }
  }

  // Serialize inbound chunks so header parsing, dialing and writes stay in
  // order even though each step is async.
  let chain = Promise.resolve();
  const enqueue = (chunk) => {
    chain = chain
      .then(() => processChunk(chunk))
      .catch(() => {
        closeRemote();
        closeWs(1011, 'session failed');
      });
  };

  server.addEventListener('message', (event) => {
    const data = event.data;
    if (typeof data === 'string') {
      enqueue(new TextEncoder().encode(data));
    } else if (data instanceof ArrayBuffer) {
      enqueue(new Uint8Array(data));
    } else if (ArrayBuffer.isView(data)) {
      enqueue(new Uint8Array(data.buffer, data.byteOffset, data.byteLength));
    }
  });

  if (earlyData && earlyData.length > 0) enqueue(earlyData);

  await chain;
}

// ---------------------------------------------------------------------------
// Worker entrypoint
// ---------------------------------------------------------------------------

export default {
  async fetch(request, env, ctx) {
    const upgrade = request.headers.get('Upgrade');
    if (upgrade && upgrade.toLowerCase() === 'websocket') {
      const pair = new WebSocketPair();
      const client = pair[0];
      const server = pair[1];
      server.accept();

      const earlyDataHeader = request.headers.get('sec-websocket-protocol') || '';
      const earlyData = earlyDataHeader ? decodeEarlyData(earlyDataHeader) : null;

      const sessionPromise = runSession(server, earlyData).catch(() => {
        try {
          server.close(1011, 'session failed');
        } catch {
          // ignore
        }
      });
      if (ctx && typeof ctx.waitUntil === 'function') {
        ctx.waitUntil(sessionPromise);
      }

      const headers = {};
      if (earlyDataHeader) {
        // Echo the offered subprotocol back, as WebSocket clients expect the
        // server to select one of the protocols they offered (early data
        // rides in this header for VLESS-over-WS clients).
        headers['Sec-WebSocket-Protocol'] = earlyDataHeader;
      }
      return new Response(null, { status: 101, webSocket: client, headers });
    }

    const url = new URL(request.url);
    if (request.method === 'GET' && url.pathname === '/') {
      return new Response('SAVAGE VPN OK', {
        headers: { 'content-type': 'text/plain; charset=utf-8' },
      });
    }

    return new Response('Not Found', { status: 404 });
  },
};
