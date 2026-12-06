import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';
import { decryptChromiumCookie } from '../src/browser-cookie.mjs';
import { MODELS, server } from '../src/plugin.mjs';

function encryptChromiumV10(plaintextBuf, password) {
  const key = crypto.pbkdf2Sync(password, 'saltysalt', 1003, 16, 'sha1');
  const iv = Buffer.alloc(16, 0x20);
  const cipher = crypto.createCipheriv('aes-128-cbc', key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintextBuf), cipher.final()]);
  return Buffer.concat([Buffer.from('v10', 'utf8'), encrypted]);
}

async function withMockFetch(handler, fn) {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = handler;
  try {
    return await fn();
  } finally {
    globalThis.fetch = originalFetch;
  }
}

test('all models declare tool_call: false', () => {
  for (const model of Object.values(MODELS)) {
    assert.equal(model.capabilities?.tool_call, false);
  }
});

test('decryptChromiumCookie handles v24 host digest and pre-v24 cookies without truncating', () => {
  const password = 'test-safe-storage-password';
  const hostKey = '.today.ai';

  // Chromium v24+: 32-byte sha256(host_key) digest prefix
  const v24Token = 'fG4lpGR4abcdefgh1234567890.signaturePartWithPercentEncodedEqualsfnDFU%3D';
  const digest = crypto.createHash('sha256').update(hostKey, 'utf8').digest();
  const v24Buf = encryptChromiumV10(Buffer.concat([digest, Buffer.from(v24Token, 'utf8')]), password);
  assert.equal(decryptChromiumCookie(v24Buf, password, hostKey), v24Token);

  // Pre-v24 Edge cookie: no 32-byte host digest prefix
  const legacyToken = 'edgeSessTok0123456789abcdefghijklmnopqrstuvwxyz.Ab12Cd34Ef56Gh78';
  const legacyBuf = encryptChromiumV10(Buffer.from(legacyToken, 'utf8'), password);
  assert.equal(decryptChromiumCookie(legacyBuf, password, hostKey), legacyToken);
});

test('today-default explicitly selects model.auto after another model was used', async () => {
  const selections = [];
  let activeModel = 'model.unknown';
  const repliesByClientId = new Map();

  await withMockFetch(async (url, init) => {
    const href = String(url);
    if (href === 'https://auth.today.ai/api/auth/token') {
      return Response.json({ token: 'eyJ.mock.jwt' });
    }
    if (href.endsWith('/api/cloud/v1/model-services/selection')) {
      const payload = JSON.parse(init.body);
      selections.push(payload.optionId);
      activeModel = payload.optionId;
      return Response.json({ ok: true });
    }
    if (href.endsWith('/api/cloud/v1/messages')) {
      const payload = JSON.parse(init.body);
      repliesByClientId.set(payload.clientMessageId, `served-by:${activeModel}`);
      return Response.json({ canonicalMessage: { id: 'u-1', conversationId: 'conv-1' } });
    }
    if (href.includes('/api/cloud/v1/conversations/messages')) {
      const items = [...repliesByClientId.entries()].map(([cid, text], idx) => ({
        id: `a-${idx}`,
        conversationId: 'conv-1',
        role: 'assistant',
        originClientMessageId: cid,
        content: text,
        isFinal: true,
        state: 'completed',
      }));
      return Response.json({ data: { items } });
    }
    throw new Error(`Unexpected URL: ${href}`);
  }, async () => {
    const plugin = await server({}, { pollIntervalMs: 1 });
    const loaded = await plugin.auth.loader(async () => ({ access: 'session-cookie-1' }));

    const r1 = await loaded.fetch('https://today.ai/v1/chat/completions', {
      method: 'POST',
      body: JSON.stringify({ model: 'glm-5.3-flash', messages: [{ role: 'user', content: 'hi' }] }),
    });
    assert.equal(r1.status, 200);
    assert.equal(r1.headers.get('content-type'), 'application/json');
    const j1 = await r1.json();
    assert.equal(j1.model, 'glm-5.3-flash');
    assert.equal(j1.choices[0].message.content, 'served-by:model.glm-5.3-flash');

    const r2 = await loaded.fetch('https://today.ai/v1/chat/completions', {
      method: 'POST',
      body: JSON.stringify({ model: 'today-default', messages: [{ role: 'user', content: 'hi again' }] }),
    });
    assert.equal(r2.status, 200);
    const j2 = await r2.json();
    assert.equal(j2.model, 'today-default');
    assert.equal(j2.choices[0].message.content, 'served-by:model.auto');
    assert.deepEqual(selections, ['model.glm-5.3-flash', 'model.auto']);
  });
});

test('concurrent requests for two models serialize selection + POST and never cross models', async () => {
  let activeModel = 'model.unset';
  const repliesByClientId = new Map();

  await withMockFetch(async (url, init) => {
    const href = String(url);
    if (href === 'https://auth.today.ai/api/auth/token') {
      return Response.json({ token: 'eyJ.mock.jwt' });
    }
    if (href.endsWith('/api/cloud/v1/model-services/selection')) {
      activeModel = JSON.parse(init.body).optionId;
      return Response.json({ ok: true });
    }
    if (href.endsWith('/api/cloud/v1/messages')) {
      const payload = JSON.parse(init.body);
      await new Promise((r) => setTimeout(r, 25));
      repliesByClientId.set(payload.clientMessageId, `served-by:${activeModel}`);
      return Response.json({ canonicalMessage: { id: `u-${payload.clientMessageId}`, conversationId: 'conv-1' } });
    }
    if (href.includes('/api/cloud/v1/conversations/messages')) {
      const items = [...repliesByClientId.entries()].map(([cid, text]) => ({
        id: `a-${cid}`,
        conversationId: 'conv-1',
        role: 'assistant',
        originClientMessageId: cid,
        content: text,
        isFinal: true,
        state: 'completed',
      }));
      return Response.json({ data: { items } });
    }
    throw new Error(`Unexpected URL: ${href}`);
  }, async () => {
    const plugin = await server({}, { pollIntervalMs: 1 });
    const loaded = await plugin.auth.loader(async () => ({ access: 'session-cookie-race' }));

    const [resA, resB] = await Promise.all([
      loaded.fetch('https://today.ai/v1/chat/completions', {
        method: 'POST',
        body: JSON.stringify({ model: 'gpt-6-luna', messages: [{ role: 'user', content: 'A' }] }),
      }),
      loaded.fetch('https://today.ai/v1/chat/completions', {
        method: 'POST',
        body: JSON.stringify({ model: 'qwen3.8-flash', messages: [{ role: 'user', content: 'B' }] }),
      }),
    ]);

    const bodyA = await resA.json();
    const bodyB = await resB.json();
    assert.equal(bodyA.model, 'gpt-6-luna');
    assert.equal(bodyA.choices[0].message.content, 'served-by:model.gpt-6-luna');
    assert.equal(bodyB.model, 'qwen3.8-flash');
    assert.equal(bodyB.choices[0].message.content, 'served-by:model.qwen3.8-flash');
  });
});

test('upstream 401/429/403 return vendor HTTP status, body, and X-Magpie-Sign-In header', async () => {
  // 1. 401 from auth.today.ai/api/auth/token -> 401 + expired
  await withMockFetch(async () => {
    return new Response(JSON.stringify({ error: 'session_expired' }), {
      status: 401,
      headers: { 'content-type': 'application/json' },
    });
  }, async () => {
    const plugin = await server({}, { pollIntervalMs: 1 });
    const loaded = await plugin.auth.loader(async () => ({ access: 'expired-session' }));
    const res = await loaded.fetch('https://today.ai/v1/chat/completions', {
      method: 'POST',
      body: JSON.stringify({ model: 'gpt-6-luna', messages: [{ role: 'user', content: 'hi' }] }),
    });
    assert.equal(res.status, 401);
    assert.equal(res.headers.get('x-magpie-sign-in'), 'expired');
    assert.deepEqual(await res.json(), { error: 'session_expired' });
  });

  // 2. 429 from POST /messages -> 429 + retry-after + kept
  await withMockFetch(async (url) => {
    const href = String(url);
    if (href === 'https://auth.today.ai/api/auth/token') return Response.json({ token: 'eyJ.jwt' });
    if (href.endsWith('/selection')) return Response.json({ ok: true });
    if (href.endsWith('/messages')) {
      return new Response(JSON.stringify({ error: 'too_many_requests' }), {
        status: 429,
        headers: { 'content-type': 'application/json', 'retry-after': '12' },
      });
    }
    throw new Error(`Unexpected URL: ${href}`);
  }, async () => {
    const plugin = await server({}, { pollIntervalMs: 1 });
    const loaded = await plugin.auth.loader(async () => ({ access: 'rate-limited-session' }));
    const res = await loaded.fetch('https://today.ai/v1/chat/completions', {
      method: 'POST',
      body: JSON.stringify({ model: 'gpt-6-luna', messages: [{ role: 'user', content: 'hi' }] }),
    });
    assert.equal(res.status, 429);
    assert.equal(res.headers.get('retry-after'), '12');
    assert.equal(res.headers.get('x-magpie-sign-in'), 'kept');
    assert.deepEqual(await res.json(), { error: 'too_many_requests' });
  });

  // 3. 403 from PUT /selection -> 403 + kept, no POST /messages sent
  let postCalled = false;
  await withMockFetch(async (url) => {
    const href = String(url);
    if (href === 'https://auth.today.ai/api/auth/token') return Response.json({ token: 'eyJ.jwt' });
    if (href.endsWith('/selection')) {
      return new Response(JSON.stringify({ error: 'pro_required' }), {
        status: 403,
        headers: { 'content-type': 'application/json' },
      });
    }
    if (href.endsWith('/messages')) {
      postCalled = true;
      return Response.json({ ok: true });
    }
    throw new Error(`Unexpected URL: ${href}`);
  }, async () => {
    const plugin = await server({}, { pollIntervalMs: 1 });
    const loaded = await plugin.auth.loader(async () => ({ access: 'free-session' }));
    const res = await loaded.fetch('https://today.ai/v1/chat/completions', {
      method: 'POST',
      body: JSON.stringify({ model: 'claude-opus-5-5', messages: [{ role: 'user', content: 'hi' }] }),
    });
    assert.equal(res.status, 403);
    assert.equal(res.headers.get('x-magpie-sign-in'), 'kept');
    assert.equal(postCalled, false);
    assert.deepEqual(await res.json(), { error: 'pro_required' });
  });
});

test('401 and 403 during polling stop immediately on first poll instead of timing out', async () => {
  for (const pollStatus of [401, 403]) {
    let pollCount = 0;
    await withMockFetch(async (url) => {
      const href = String(url);
      if (href === 'https://auth.today.ai/api/auth/token') return Response.json({ token: 'eyJ.jwt' });
      if (href.endsWith('/selection')) return Response.json({ ok: true });
      if (href.endsWith('/messages')) return Response.json({ canonicalMessage: { id: 'u1', conversationId: 'c1' } });
      if (href.includes('/conversations/messages')) {
        pollCount += 1;
        return new Response(JSON.stringify({ error: 'unauthorized' }), {
          status: pollStatus,
          headers: { 'content-type': 'application/json' },
        });
      }
      throw new Error(`Unexpected URL: ${href}`);
    }, async () => {
      const plugin = await server({}, { pollIntervalMs: 1, maxPollAttempts: 50 });
      const loaded = await plugin.auth.loader(async () => ({ access: `poll-${pollStatus}` }));
      const res = await loaded.fetch('https://today.ai/v1/chat/completions', {
        method: 'POST',
        body: JSON.stringify({ model: 'gpt-6-luna', messages: [{ role: 'user', content: 'hi' }] }),
      });
      assert.equal(pollCount, 1);
      assert.equal(res.status, pollStatus);
      assert.equal(res.headers.get('x-magpie-sign-in'), 'expired');
    });
  }
});

test('streaming emits incremental deltas, stop finish_reason, and [DONE]; init.signal aborts polling immediately', async () => {
  let streamPolls = 0;
  let lastClientId = '';
  await withMockFetch(async (url, init) => {
    const href = String(url);
    if (href === 'https://auth.today.ai/api/auth/token') return Response.json({ token: 'eyJ.jwt' });
    if (href.endsWith('/selection')) return Response.json({ ok: true });
    if (href.endsWith('/messages')) {
      lastClientId = JSON.parse(init.body).clientMessageId;
      return Response.json({ canonicalMessage: { id: 'u1', conversationId: 'c1' } });
    }
    if (href.includes('/conversations/messages')) {
      streamPolls += 1;
      const text = streamPolls === 1 ? 'Hel' : 'Hello';
      return Response.json({
        data: {
          items: [
            {
              id: 'a1',
              conversationId: 'c1',
              role: 'assistant',
              originClientMessageId: lastClientId,
              content: text,
              isFinal: streamPolls >= 2,
              state: streamPolls >= 2 ? 'completed' : 'streaming',
            },
          ],
        },
      });
    }
    throw new Error(`Unexpected URL: ${href}`);
  }, async () => {
    const plugin = await server({}, { pollIntervalMs: 1 });
    const loaded = await plugin.auth.loader(async () => ({ access: 'stream-session' }));
    const res = await loaded.fetch('https://today.ai/v1/chat/completions', {
      method: 'POST',
      body: JSON.stringify({ model: 'gpt-6-luna', stream: true, messages: [{ role: 'user', content: 'hi' }] }),
    });
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type') || '', /text\/event-stream/);
    const raw = await res.text();
    assert.match(raw, /"content":"Hel"/);
    assert.match(raw, /"content":"lo"/);
    assert.match(raw, /"finish_reason":"stop"/);
    assert.match(raw, /data: \[DONE\]/);
  });

  // Aborting via init.signal stops a non-streamed request immediately
  let abortPolls = 0;
  const ac = new AbortController();
  await withMockFetch(async (url) => {
    const href = String(url);
    if (href === 'https://auth.today.ai/api/auth/token') return Response.json({ token: 'eyJ.jwt' });
    if (href.endsWith('/selection')) return Response.json({ ok: true });
    if (href.endsWith('/messages')) return Response.json({ canonicalMessage: { id: 'u1', conversationId: 'c1' } });
    if (href.includes('/conversations/messages')) {
      abortPolls += 1;
      ac.abort();
      return Response.json({ data: { items: [] } });
    }
    throw new Error(`Unexpected URL: ${href}`);
  }, async () => {
    const plugin = await server({}, { pollIntervalMs: 50, maxPollAttempts: 480 });
    const loaded = await plugin.auth.loader(async () => ({ access: 'abort-session' }));
    await assert.rejects(
      () =>
        loaded.fetch('https://today.ai/v1/chat/completions', {
          method: 'POST',
          signal: ac.signal,
          body: JSON.stringify({ model: 'gpt-6-luna', messages: [{ role: 'user', content: 'hi' }] }),
        }),
      (err) => err?.name === 'AbortError'
    );
    assert.equal(abortPolls, 1);
  });
});

test('deleteMessagesAfterTurn is off by default and deletes turn messages when enabled', async () => {
  for (const enabled of [false, true]) {
    let deleteCalls = [];
    let lastClientId = '';
    await withMockFetch(async (url, init) => {
      const href = String(url);
      if (href === 'https://auth.today.ai/api/auth/token') return Response.json({ token: 'eyJ.jwt' });
      if (href.endsWith('/selection')) return Response.json({ ok: true });
      if (href.endsWith('/messages')) {
        lastClientId = JSON.parse(init.body).clientMessageId;
        return Response.json({ canonicalMessage: { id: 'u-del', conversationId: 'conv-del' } });
      }
      if (href.includes('/conversations/messages')) {
        return Response.json({
          data: {
            items: [
              {
                id: 'a-del',
                conversationId: 'conv-del',
                role: 'assistant',
                originClientMessageId: lastClientId,
                content: 'done',
                isFinal: true,
                state: 'completed',
              },
            ],
          },
        });
      }
      if (href.endsWith('/message-deletions')) {
        deleteCalls.push(JSON.parse(init.body));
        return Response.json({ ok: true });
      }
      throw new Error(`Unexpected URL: ${href}`);
    }, async () => {
      const plugin = await server({}, { pollIntervalMs: 1, deleteMessagesAfterTurn: enabled });
      const loaded = await plugin.auth.loader(async () => ({ access: `del-${enabled}` }));
      const res = await loaded.fetch('https://today.ai/v1/chat/completions', {
        method: 'POST',
        body: JSON.stringify({ model: 'today-default', messages: [{ role: 'user', content: 'hi' }] }),
      });
      assert.equal(res.status, 200);
      if (enabled) {
        assert.equal(deleteCalls.length, 1);
        assert.deepEqual(deleteCalls[0].messageIds.sort(), ['a-del', 'u-del']);
      } else {
        assert.equal(deleteCalls.length, 0);
      }
    });
  }
});
