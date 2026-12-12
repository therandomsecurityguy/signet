import { describe, expect, it } from 'vitest';

import { checkpointTreeSize, dialGossipPeers, parseGossipPeers } from '../../../tessera-sidecar/src/gossip.js';

function noteBody(origin: string, treeSize: number, root = 'AAAA'): string {
  return `${origin}\n${treeSize}\n${root}\n`;
}

function signedNote(origin: string, treeSize: number): string {
  return `${noteBody(origin, treeSize)}\n— ${origin} AAAA\n`;
}

describe('parseGossipPeers', () => {
  it('parses logId=url entries with optional token fragments', () => {
    const peers = parseGossipPeers('log-a=https://peer-a.example/tiles/log-a,log-b=http://peer-b:3400/tiles/log-b#tok');
    expect(peers).toEqual([
      { logId: 'log-a', tilesBaseUrl: 'https://peer-a.example/tiles/log-a' },
      { logId: 'log-b', tilesBaseUrl: 'http://peer-b:3400/tiles/log-b', token: 'tok' },
    ]);
  });

  it('returns empty for undefined/blank and rejects malformed entries', () => {
    expect(parseGossipPeers(undefined)).toEqual([]);
    expect(parseGossipPeers('  ,  ')).toEqual([]);
    expect(() => parseGossipPeers('no-equals')).toThrow();
    expect(() => parseGossipPeers('log=ftp://bad')).toThrow();
    expect(() => parseGossipPeers('=https://x')).toThrow();
  });

  it('strips trailing slashes from the base URL', () => {
    expect(parseGossipPeers('l=https://p/tiles/l///')[0]?.tilesBaseUrl).toBe('https://p/tiles/l');
  });
});

describe('checkpointTreeSize', () => {
  it('reads the second line of the note body', () => {
    expect(checkpointTreeSize(signedNote('peer.example', 42))).toBe(42);
    expect(checkpointTreeSize(noteBody('peer.example', 0))).toBe(0);
  });

  it('rejects unparseable notes', () => {
    expect(checkpointTreeSize('garbage')).toBeNull();
    expect(checkpointTreeSize('origin\nnot-a-number\nroot\n')).toBeNull();
    expect(checkpointTreeSize('origin\n-1\nroot\n')).toBeNull();
  });
});

describe('dialGossipPeers', () => {
  const registry = { apiOrigin: 'http://registry:3100', apiToken: 'reg-tok', observerId: 'dialer-1' };

  it('fetches the peer checkpoint and submits it as a peer observation', async () => {
    const calls: Array<{ url: string; method: string; body?: Record<string, unknown>; authorization?: string }> = [];
    const fetchImpl = (async (input: string | URL, init?: RequestInit) => {
      const url = String(input);
      const headers = (init?.headers ?? {}) as Record<string, string>;
      calls.push({
        url,
        method: init?.method ?? 'GET',
        ...(init?.body ? { body: JSON.parse(String(init.body)) as Record<string, unknown> } : {}),
        ...(headers['authorization'] ? { authorization: headers['authorization'] } : {}),
      });
      if (url.endsWith('/checkpoint')) {
        return new Response(signedNote('peer.example', 7), { status: 200 });
      }
      return new Response(JSON.stringify({ observation_artifact_urn: 'urn:sg:artifact:sha256:x' }), { status: 200 });
    }) as typeof fetch;

    const results = await dialGossipPeers({
      peers: [{ logId: 'log-a', tilesBaseUrl: 'https://peer.example/tiles/log-a', token: 'peer-tok' }],
      registry,
      fetchImpl,
    });

    expect(results).toEqual([
      { logId: 'log-a', tilesBaseUrl: 'https://peer.example/tiles/log-a', status: 'observed', detail: 'observed checkpoint at tree size 7', treeSize: 7 },
    ]);
    expect(calls[0]).toMatchObject({ url: 'https://peer.example/tiles/log-a/checkpoint', authorization: 'Bearer peer-tok' });
    expect(calls[1]).toMatchObject({
      url: 'http://registry:3100/v1/transparency-logs/log-a/observations',
      method: 'POST',
      authorization: 'Bearer reg-tok',
    });
    expect(calls[1]?.body).toMatchObject({
      observed_from_type: 'peer',
      observed_from_id: 'https://peer.example/tiles/log-a',
      source_channel: 'tlog-tiles-gossip',
      observer_id: 'dialer-1',
      observer_type: 'gossip-dialer',
    });
    expect(String(calls[1]?.body?.['signed_note'])).toContain('peer.example');
  });

  it('skips submission when the tree size is not newer than last observed', async () => {
    let submitted = 0;
    const fetchImpl = (async (input: string | URL, init?: RequestInit) => {
      if (String(input).endsWith('/checkpoint')) return new Response(signedNote('peer.example', 5), { status: 200 });
      submitted += 1;
      return new Response('{}', { status: 200 });
    }) as typeof fetch;

    const results = await dialGossipPeers({
      peers: [{ logId: 'log-a', tilesBaseUrl: 'https://peer.example/tiles/log-a' }],
      registry,
      lastObserved: new Map([['log-a', 5]]),
      fetchImpl,
    });
    expect(results[0]?.status).toBe('unchanged');
    expect(submitted).toBe(0);
  });

  it('reports peer failures and registry rejections without throwing', async () => {
    const fetchImpl = (async (input: string | URL) => {
      const url = String(input);
      if (url.includes('peer-down')) throw new Error('connection refused');
      if (url.endsWith('/checkpoint')) return new Response(signedNote('peer.example', 9), { status: 200 });
      return new Response(JSON.stringify({ error: { code: 'TRANSPARENCY_CHECKPOINT_SIGNATURE_INVALID', message: 'bad sig' } }), { status: 409 });
    }) as typeof fetch;

    const results = await dialGossipPeers({
      peers: [
        { logId: 'log-down', tilesBaseUrl: 'https://peer-down.example/tiles/log-down' },
        { logId: 'log-bad', tilesBaseUrl: 'https://peer-bad.example/tiles/log-bad' },
      ],
      registry,
      fetchImpl,
    });
    expect(results[0]).toMatchObject({ status: 'failed', detail: 'connection refused' });
    expect(results[1]).toMatchObject({ status: 'failed', treeSize: 9 });
    expect(results[1]?.detail).toContain('TRANSPARENCY_CHECKPOINT_SIGNATURE_INVALID');
  });

  it('reports non-200 peer checkpoint responses as failed', async () => {
    const fetchImpl = (async () => new Response('not found', { status: 404 })) as typeof fetch;
    const results = await dialGossipPeers({
      peers: [{ logId: 'log-a', tilesBaseUrl: 'https://peer.example/tiles/log-a' }],
      registry,
      fetchImpl,
    });
    expect(results[0]).toMatchObject({ status: 'failed', detail: 'peer checkpoint returned 404' });
  });

  it('reports unparseable peer checkpoints as failed', async () => {
    const fetchImpl = (async () => new Response('not a note', { status: 200 })) as typeof fetch;
    const results = await dialGossipPeers({
      peers: [{ logId: 'log-a', tilesBaseUrl: 'https://peer.example/tiles/log-a' }],
      registry,
      fetchImpl,
    });
    expect(results[0]).toMatchObject({ status: 'failed', detail: 'peer checkpoint is not a parseable signed note' });
  });
});