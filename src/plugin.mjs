import crypto from 'node:crypto';
import { findTodayAiBrowserSession, resolveSelectedBrowser } from './browser-cookie.mjs';

export const PROVIDER = 'today-ai';
export const NAME = 'Today AI (Web)';
export const DEFAULT_ORIGIN = 'https://today.ai';

const MODEL_CAPABILITIES = { tool_call: false };

export const MODELS = {
  'today-default': {
    id: 'today-default',
    name: 'Today AI (Auto / Sunny)',
    capabilities: MODEL_CAPABILITIES,
    limit: { context: 128000, output: 16384 },
  },
  'gpt-6-luna': {
    id: 'gpt-6-luna',
    name: 'GPT-6 Luna (1x)',
    capabilities: MODEL_CAPABILITIES,
    limit: { context: 128000, output: 16384 },
  },
  'gpt-6.1-sol': {
    id: 'gpt-6.1-sol',
    name: 'GPT-6.1 Sol (Pro 6x)',
    capabilities: MODEL_CAPABILITIES,
    limit: { context: 128000, output: 16384 },
  },
  'claude-sonnet-5-5': {
    id: 'claude-sonnet-5-5',
    name: 'Claude Sonnet 5.5 (Pro 8x)',
    capabilities: MODEL_CAPABILITIES,
    limit: { context: 200000, output: 16384 },
  },
  'claude-opus-5-5': {
    id: 'claude-opus-5-5',
    name: 'Claude Opus 5.5 (Pro 16x)',
    capabilities: MODEL_CAPABILITIES,
    limit: { context: 200000, output: 16384 },
  },
  'deepseek-v4.1-flash': {
    id: 'deepseek-v4.1-flash',
    name: 'DeepSeek V4.1 Flash (1x)',
    capabilities: MODEL_CAPABILITIES,
    limit: { context: 128000, output: 16384 },
  },
  'qwen3.8-flash': {
    id: 'qwen3.8-flash',
    name: 'Qwen3.8 Flash (1x)',
    capabilities: MODEL_CAPABILITIES,
    limit: { context: 128000, output: 16384 },
  },
  'glm-5.3-flash': {
    id: 'glm-5.3-flash',
    name: 'GLM 5.3 Flash (1x)',
    capabilities: MODEL_CAPABILITIES,
    limit: { context: 128000, output: 16384 },
  },
};

const UA = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36';
const DEFAULT_MAX_POLL_ATTEMPTS = 480;
const DEFAULT_POLL_INTERVAL_MS = 500;

class UpstreamHttpError extends Error {
  constructor(message, { status = 502, statusText = '', body = '', contentType = '', retryAfter = '', signIn = '' } = {}) {
    super(message);
    this.name = 'UpstreamHttpError';
    this.status = status;
    this.statusText = statusText;
    this.body = body;
    this.contentType = contentType;
    this.retryAfter = retryAfter;
    if (signIn) {
      this.signIn = signIn;
    }
  }
}

function errorTypeForStatus(status) {
  if (status === 401) return 'authentication_error';
  if (status === 403) return 'permission_error';
  if (status === 429) return 'rate_limit_error';
  if (status === 504) return 'timeout_error';
  if (status >= 400 && status < 500) return 'invalid_request_error';
  return 'api_error';
}

function jsonErrorResponse(status, message, { signIn = '', type = '', retryAfter = '' } = {}) {
  const headers = new Headers({ 'content-type': 'application/json' });
  if (signIn) headers.set('x-magpie-sign-in', signIn);
  if (retryAfter) headers.set('retry-after', String(retryAfter));
  return new Response(
    JSON.stringify({
      error: {
        message,
        type: type || errorTypeForStatus(status),
      },
    }),
    { status, headers }
  );
}

function upstreamErrorToResponse(err) {
  const status = Number.isFinite(err?.status) ? err.status : 502;
  const headers = new Headers();
  if (err?.signIn) headers.set('x-magpie-sign-in', err.signIn);
  if (err?.retryAfter) headers.set('retry-after', String(err.retryAfter));
  if (err?.body) {
    headers.set('content-type', err.contentType || 'text/plain; charset=utf-8');
    return new Response(err.body, {
      status,
      statusText: err.statusText || undefined,
      headers,
    });
  }
  return jsonErrorResponse(status, err?.message || `Today AI request failed (HTTP ${status})`, {
    signIn: err?.signIn || '',
    retryAfter: err?.retryAfter || '',
  });
}

async function readUpstreamError(res, fallbackMessage, { signIn = '' } = {}) {
  const body = await res.text().catch(() => '');
  const status = res.status || 502;
  const msg = `${fallbackMessage} (HTTP ${status})${body ? `: ${body.slice(0, 160)}` : ''}`;
  return new UpstreamHttpError(msg, {
    status,
    statusText: res.statusText || '',
    body,
    contentType: res.headers?.get?.('content-type') || '',
    retryAfter: res.headers?.get?.('retry-after') || '',
    signIn,
  });
}

function createAbortError(signal) {
  if (signal?.reason instanceof Error) {
    return signal.reason;
  }
  const err = new Error(
    typeof signal?.reason === 'string' && signal.reason
      ? signal.reason
      : 'The operation was aborted'
  );
  err.name = 'AbortError';
  return err;
}

function sleep(ms, signal) {
  if (signal?.aborted) {
    return Promise.reject(createAbortError(signal));
  }
  if (ms <= 0) {
    return Promise.resolve();
  }
  return new Promise((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer);
      reject(createAbortError(signal));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener?.('abort', onAbort);
      resolve();
    }, ms);
    signal?.addEventListener?.('abort', onAbort, { once: true });
  });
}

function raceWithAbort(promise, signal) {
  if (!signal) return promise;
  if (signal.aborted) return Promise.reject(createAbortError(signal));
  return new Promise((resolve, reject) => {
    const onAbort = () => reject(createAbortError(signal));
    signal.addEventListener('abort', onAbort, { once: true });
    promise.then(
      (val) => {
        signal.removeEventListener('abort', onAbort);
        resolve(val);
      },
      (err) => {
        signal.removeEventListener('abort', onAbort);
        reject(err);
      }
    );
  });
}

function tokenFingerprint(sessionToken) {
  return crypto.createHash('sha256').update(String(sessionToken)).digest('hex').slice(0, 16);
}

function parseCredentialInput(rawInput) {
  const raw = String(rawInput ?? '').trim();
  if (!raw) {
    return { kind: 'empty', value: '' };
  }

  const cookieMatch = raw.match(/(?:^|;\s*)__Secure-better-auth\.session_token=([^;\s]+)/i);
  if (cookieMatch?.[1]) {
    return { kind: 'cookie', value: cookieMatch[1].trim() };
  }

  const bearerMatch = raw.match(/^Bearer\s+(.+)$/i);
  const candidate = (bearerMatch?.[1] ?? raw).trim();
  if (candidate.startsWith('eyJ')) {
    return { kind: 'jwt', value: candidate };
  }

  let decoded = candidate;
  try {
    if (/%[0-9A-Fa-f]{2}/.test(candidate)) {
      decoded = decodeURIComponent(candidate);
    }
  } catch {
    decoded = candidate;
  }

  return { kind: 'cookie', value: decoded.trim() };
}

function buildCookieHeader(sessionValue) {
  if (!sessionValue) return '';
  const trimmed = String(sessionValue).trim();
  if (trimmed.includes('__Secure-better-auth.session_token=')) {
    return trimmed;
  }
  return `__Secure-better-auth.session_token=${trimmed}`;
}

function normalizeContent(content) {
  if (typeof content === 'string') return content;
  if (Array.isArray(content)) {
    return content
      .map((p) => {
        if (typeof p === 'string') return p;
        if (p?.type === 'text' && typeof p.text === 'string') return p.text;
        return '';
      })
      .filter(Boolean)
      .join('\n');
  }
  return String(content ?? '');
}

function buildPromptText(messages) {
  const valid = (messages || []).filter((m) => {
    if (!m) return false;
    if (m.role === 'tool' || Array.isArray(m.tool_calls)) return false;
    return normalizeContent(m.content).trim().length > 0;
  });
  if (valid.length === 0) return '';
  if (valid.length === 1 && valid[0].role === 'user') {
    return normalizeContent(valid[0].content);
  }
  return valid
    .map((m) => {
      const label = m.role === 'system' ? 'System' : m.role === 'assistant' ? 'Assistant' : 'User';
      return `${label}: ${normalizeContent(m.content)}`;
    })
    .join('\n\n');
}

function extractReplyText(msg) {
  if (!msg) return '';
  if (typeof msg.content === 'string') return msg.content;
  const parts = msg.body?.parts || [];
  return parts
    .filter((p) => p && (!p.messageType || p.messageType === 'text'))
    .map((p) => {
      const t = p?.content?.text ?? p?.text ?? '';
      return Array.isArray(t) ? t.filter((x) => typeof x === 'string').join('\n') : String(t);
    })
    .filter(Boolean)
    .join('\n');
}

function isReactionOnly(msg) {
  const parts = msg?.body?.parts || [];
  return parts.length > 0 && parts.every((p) => p?.messageType === 'reaction');
}

function matchesRequestMessage(msg, clientMessageId) {
  if (!msg) return false;
  if (msg.originClientMessageId === clientMessageId) return true;
  if (Array.isArray(msg.originClientMessageIds) && msg.originClientMessageIds.includes(clientMessageId)) {
    return true;
  }
  return false;
}

class AccountSessionPool {
  constructor() {
    this.jwtCache = new Map();
    this.dispatchQueues = new Map();
    this.lastSelectedOption = new Map();
  }

  invalidateJwt(fp) {
    if (fp) {
      this.jwtCache.delete(fp);
    }
  }

  async resolveJwt(origin, rawCredential, signal) {
    const parsed = parseCredentialInput(rawCredential);
    if (parsed.kind === 'empty' || !parsed.value) {
      throw new UpstreamHttpError('Today AI 未提供有效登录凭证，请先完成登录', {
        status: 401,
        signIn: 'expired',
      });
    }
    if (parsed.kind === 'jwt') {
      return parsed.value;
    }

    const sessionToken = parsed.value;
    const fp = tokenFingerprint(sessionToken);
    const now = Date.now();
    const cached = this.jwtCache.get(fp);
    if (cached && cached.exp > now + 60_000) {
      return cached.jwt;
    }

    const authHost = `https://auth.${new URL(origin).hostname.replace(/^www\./, '')}`;
    const res = await fetch(`${authHost}/api/auth/token`, {
      method: 'GET',
      headers: {
        accept: 'application/json',
        cookie: buildCookieHeader(sessionToken),
        origin,
        referer: `${origin}/today`,
        'user-agent': UA,
      },
      signal,
    });

    if (!res.ok) {
      const isAuthRefused = res.status === 401 || res.status === 403;
      if (isAuthRefused) {
        this.jwtCache.delete(fp);
      }
      throw await readUpstreamError(res, '刷新 Today AI JWT 失败', {
        signIn: isAuthRefused ? 'expired' : 'kept',
      });
    }

    const data = await res.json().catch(() => null);
    if (!data?.token) {
      throw new UpstreamHttpError('刷新 Today AI JWT 失败: 响应缺少 token 字段', {
        status: 502,
        signIn: 'kept',
      });
    }

    this.jwtCache.set(fp, { jwt: data.token, exp: now + 50 * 60_000 });
    return data.token;
  }

  // Hold the per-account lock across both model selection PUT and message POST
  // so concurrent requests for different models never race on the active selection.
  async runSerializedDispatch(fp, fn, signal) {
    if (signal?.aborted) {
      throw createAbortError(signal);
    }
    const prev = this.dispatchQueues.get(fp) ?? Promise.resolve();
    let release;
    const gate = new Promise((resolve) => {
      release = resolve;
    });
    const next = prev.catch(() => {}).then(() => gate);
    this.dispatchQueues.set(fp, next);

    try {
      await raceWithAbort(prev.catch(() => {}), signal);
      if (signal?.aborted) {
        throw createAbortError(signal);
      }
      return await fn();
    } finally {
      release();
      if (this.dispatchQueues.get(fp) === next) {
        this.dispatchQueues.delete(fp);
      }
    }
  }
}

async function cleanupConversationMessages(origin, headers, conversationId, messageIds, deleteAfterTurn) {
  if (!deleteAfterTurn) return;
  const uniqueIds = [...new Set((messageIds || []).filter(Boolean))];
  if (!conversationId || uniqueIds.length === 0) return;
  try {
    await fetch(`${origin}/api/cloud/v1/conversations/${encodeURIComponent(conversationId)}/message-deletions`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        requestId: crypto.randomUUID(),
        messageIds: uniqueIds,
      }),
    });
  } catch {
    // 清理失败不影响主请求结果
  }
}

function makeBrowserAuthMethod(origin, _id, label, browserKey) {
  return {
    type: 'oauth',
    label,
    async authorize() {
      return {
        url: `${origin}/today`,
        instructions: `仅在明确触发此登录方式时读取 ${resolveSelectedBrowser(browserKey)?.label ?? browserKey} 的 today.ai Cookie（macOS 可能弹出钥匙串授权框）；若不想访问钥匙串，请改用手动粘贴模式。`,
        method: 'auto',
        async callback() {
          const found = await findTodayAiBrowserSession(browserKey);
          if (!found?.sessionToken) {
            return {
              type: 'failed',
              error: `未读取到 ${resolveSelectedBrowser(browserKey)?.label ?? browserKey} 中的 today.ai 登录态，请先登录 https://today.ai 或使用手动粘贴模式。`,
            };
          }
          return {
            type: 'success',
            provider: PROVIDER,
            access: found.sessionToken,
            key: found.sessionToken,
            refresh: found.sessionToken,
            expires: Date.now() + 30 * 24 * 3600 * 1000,
          };
        },
      };
    },
  };
}

export const server = async (_input, _options) => {
  const origin = _options?.origin ?? DEFAULT_ORIGIN;
  const deleteAfterTurn = _options?.deleteMessagesAfterTurn === true;
  const pollIntervalMs =
    typeof _options?.pollIntervalMs === 'number' && _options.pollIntervalMs >= 0
      ? _options.pollIntervalMs
      : DEFAULT_POLL_INTERVAL_MS;
  const maxPollAttempts =
    Number.isInteger(_options?.maxPollAttempts) && _options.maxPollAttempts > 0
      ? _options.maxPollAttempts
      : DEFAULT_MAX_POLL_ATTEMPTS;
  const pool = new AccountSessionPool();

  const providerConfig = {
    name: NAME,
    npm: '@ai-sdk/openai-compatible',
    api: origin,
    models: MODELS,
  };

  return {
    config(config) {
      config.provider ??= {};
      config.provider[PROVIDER] ??= providerConfig;
    },

    auth: {
      provider: PROVIDER,
      methods: [
        {
          type: 'api',
          label: 'Paste Session Cookie / Token',
          async authorize(inputs) {
            const parsed = parseCredentialInput(inputs?.key || inputs?.token || '');
            if (parsed.kind === 'empty' || !parsed.value) {
              return { type: 'failed', error: '输入不能为空' };
            }
            return {
              type: 'success',
              provider: PROVIDER,
              access: parsed.value,
              key: parsed.value,
            };
          },
        },
        makeBrowserAuthMethod(origin, 'browser-chrome', 'Sign in with Browser: Google Chrome', 'chrome'),
        makeBrowserAuthMethod(origin, 'browser-arc', 'Sign in with Browser: Arc', 'arc'),
        makeBrowserAuthMethod(origin, 'browser-brave', 'Sign in with Browser: Brave', 'brave'),
        makeBrowserAuthMethod(origin, 'browser-edge', 'Sign in with Browser: Microsoft Edge', 'edge'),
      ],

      async loader(getAuth) {
        return {
          apiKey: 'today-ai-web',
          async fetch(_url, init) {
            const signal = init?.signal;
            if (signal?.aborted) {
              throw createAbortError(signal);
            }

            const authData = await getAuth();
            const rawSession = authData?.access || authData?.refresh || authData?.key || '';
            if (!rawSession) {
              return jsonErrorResponse(
                401,
                'Today AI 账号未登录，请先在插件认证中粘贴 Token 或选择指定浏览器登录',
                { signIn: 'expired' }
              );
            }

            const parsed = parseCredentialInput(rawSession);
            const sessionToken = parsed.value;
            const body = init?.body ? JSON.parse(init.body) : {};
            const messages = body.messages || [];
            const streaming = body.stream === true;
            const modelId = body.model || 'today-default';

            let jwt;
            try {
              jwt = await pool.resolveJwt(origin, rawSession, signal);
            } catch (err) {
              if (err instanceof UpstreamHttpError) {
                return upstreamErrorToResponse(err);
              }
              throw err;
            }

            const fp = tokenFingerprint(sessionToken);
            const cookie = buildCookieHeader(sessionToken);

            const commonHeaders = {
              accept: '*/*',
              authorization: `Bearer ${jwt}`,
              'content-type': 'application/json',
              cookie,
              origin,
              referer: `${origin}/today`,
              'user-agent': UA,
              'x-app-version': '2.0.0',
              'x-client-platform': 'web',
              'x-device-id': `web_${crypto.randomUUID()}`,
            };

            const targetOptionId =
              modelId && modelId !== 'today-default'
                ? modelId.startsWith('model.')
                  ? modelId
                  : `model.${modelId}`
                : 'model.auto';

            const promptText = buildPromptText(messages);
            const clientMessageId = `00001${crypto.randomUUID().replace(/-/g, '').slice(0, 24).toUpperCase()}`;

            let dispatchResult;
            try {
              dispatchResult = await pool.runSerializedDispatch(
                fp,
                async () => {
                  if (pool.lastSelectedOption.get(fp) !== targetOptionId) {
                    const selRes = await fetch(`${origin}/api/cloud/v1/model-services/selection`, {
                      method: 'PUT',
                      headers: commonHeaders,
                      body: JSON.stringify({ optionId: targetOptionId }),
                      signal,
                    });
                    if (!selRes.ok) {
                      const isAuthExpired = selRes.status === 401;
                      if (isAuthExpired) {
                        pool.invalidateJwt(fp);
                      }
                      throw await readUpstreamError(selRes, `切换模型 ${modelId} 失败`, {
                        signIn: isAuthExpired ? 'expired' : 'kept',
                      });
                    }
                    pool.lastSelectedOption.set(fp, targetOptionId);
                  }

                  const postRes = await fetch(`${origin}/api/cloud/v1/messages`, {
                    method: 'POST',
                    headers: { ...commonHeaders, 'x-request-id': crypto.randomUUID() },
                    body: JSON.stringify({
                      body: {
                        parts: [{ id: crypto.randomUUID(), type: 'text', text: promptText }],
                      },
                      clientMessageId,
                      isMainChat: true,
                    }),
                    signal,
                  });

                  if (!postRes.ok) {
                    const isAuthExpired = postRes.status === 401;
                    if (isAuthExpired) {
                      pool.invalidateJwt(fp);
                    }
                    throw await readUpstreamError(postRes, 'Today AI 投递消息失败', {
                      signIn: isAuthExpired ? 'expired' : 'kept',
                    });
                  }

                  const postJson = await postRes.json().catch(() => null);
                  return { postJson };
                },
                signal
              );
            } catch (err) {
              if (err instanceof UpstreamHttpError) {
                return upstreamErrorToResponse(err);
              }
              throw err;
            }

            const postJson = dispatchResult.postJson;
            let conversationId = postJson?.canonicalMessage?.conversationId || '';
            const trackedIds = new Set();
            if (postJson?.canonicalMessage?.id) {
              trackedIds.add(postJson.canonicalMessage.id);
            }

            const chatId = `chatcmpl-${crypto.randomUUID()}`;
            const created = Math.floor(Date.now() / 1000);
            let sentLen = 0;
            let cleanedUp = false;

            const runCleanupOnce = async () => {
              if (cleanedUp) return;
              cleanedUp = true;
              await cleanupConversationMessages(
                origin,
                commonHeaders,
                conversationId,
                [...trackedIds],
                deleteAfterTurn
              );
            };

            const pollOnce = async (pollSignal) => {
              const listRes = await fetch(
                `${origin}/api/cloud/v1/conversations/messages?isMainChat=true&limit=20`,
                { method: 'GET', headers: commonHeaders, signal: pollSignal }
              );

              if (listRes.status === 401 || listRes.status === 403) {
                pool.invalidateJwt(fp);
                const err = await readUpstreamError(listRes, 'Today AI 会话鉴权已失效，请重新登录', {
                  signIn: 'expired',
                });
                return { type: 'auth_error', error: err, response: upstreamErrorToResponse(err) };
              }

              if (!listRes.ok) {
                return { type: 'pending', delta: '', fullText: '' };
              }

              const json = await listRes.json().catch(() => null);
              const items = json?.data?.items || [];
              if (!conversationId && items[0]?.conversationId) {
                conversationId = items[0].conversationId;
              }

              for (const m of items) {
                if (m.clientMessageId === clientMessageId || matchesRequestMessage(m, clientMessageId)) {
                  if (m.id) trackedIds.add(m.id);
                }
              }

              const reply = [...items]
                .reverse()
                .find(
                  (m) =>
                    m.role === 'assistant' &&
                    matchesRequestMessage(m, clientMessageId) &&
                    !isReactionOnly(m)
                );

              if (!reply) {
                return { type: 'pending', delta: '', fullText: '' };
              }

              const fullText = extractReplyText(reply);
              let delta = '';
              if (fullText.length > sentLen) {
                delta = fullText.slice(sentLen);
                sentLen = fullText.length;
              }

              if (reply.state === 'failed') {
                return {
                  type: 'failed',
                  delta,
                  fullText,
                  error: new UpstreamHttpError('Today AI 助手回复失败 (state: failed)', {
                    status: 502,
                    signIn: 'kept',
                  }),
                };
              }

              if (reply.isFinal === true || reply.state === 'completed') {
                return { type: 'completed', delta, fullText };
              }

              return { type: 'pending', delta, fullText };
            };

            if (!streaming) {
              let skipCleanup = false;
              try {
                for (let i = 0; i < maxPollAttempts; i++) {
                  await sleep(pollIntervalMs, signal);
                  const step = await pollOnce(signal);
                  if (step.type === 'auth_error') {
                    skipCleanup = true;
                    return step.response;
                  }
                  if (step.type === 'failed') {
                    return upstreamErrorToResponse(step.error);
                  }
                  if (step.type === 'completed') {
                    return new Response(
                      JSON.stringify({
                        id: chatId,
                        object: 'chat.completion',
                        created,
                        model: modelId,
                        choices: [
                          {
                            index: 0,
                            message: { role: 'assistant', content: step.fullText },
                            finish_reason: 'stop',
                          },
                        ],
                      }),
                      { status: 200, headers: { 'content-type': 'application/json' } }
                    );
                  }
                }
                return jsonErrorResponse(
                  504,
                  `等待 Today AI 回复超时 (${(maxPollAttempts * pollIntervalMs) / 1000}s)`,
                  { signIn: 'kept', type: 'timeout_error' }
                );
              } finally {
                if (!skipCleanup) {
                  await runCleanupOnce();
                }
              }
            }

            // Streaming mode: run the first poll before emitting HTTP 200 headers so an
            // immediate 401/403 or failed reply returns the proper HTTP status and signIn header.
            let firstStep;
            try {
              await sleep(pollIntervalMs, signal);
              firstStep = await pollOnce(signal);
            } catch (err) {
              await runCleanupOnce();
              throw err;
            }

            if (firstStep.type === 'auth_error') {
              return firstStep.response;
            }
            if (firstStep.type === 'failed') {
              await runCleanupOnce();
              return upstreamErrorToResponse(firstStep.error);
            }

            const encoder = new TextEncoder();
            const encodeDeltaFrame = (delta) =>
              encoder.encode(
                `data: ${JSON.stringify({
                  id: chatId,
                  object: 'chat.completion.chunk',
                  created,
                  model: modelId,
                  choices: [{ index: 0, delta: { content: delta }, finish_reason: null }],
                })}\n\n`
              );
            const encodeEndFrame = () =>
              encoder.encode(
                `data: ${JSON.stringify({
                  id: chatId,
                  object: 'chat.completion.chunk',
                  created,
                  model: modelId,
                  choices: [{ index: 0, delta: {}, finish_reason: 'stop' }],
                })}\n\ndata: [DONE]\n\n`
              );

            const streamAbort = new AbortController();
            const onOuterAbort = () => streamAbort.abort(createAbortError(signal));
            if (signal) {
              if (signal.aborted) {
                streamAbort.abort(createAbortError(signal));
              } else {
                signal.addEventListener('abort', onOuterAbort, { once: true });
              }
            }

            const stream = new ReadableStream({
              async start(controller) {
                let completed = firstStep.type === 'completed';
                let skipCleanup = false;
                let terminated = false;
                try {
                  if (firstStep.delta) {
                    controller.enqueue(encodeDeltaFrame(firstStep.delta));
                  }
                  if (completed) {
                    controller.enqueue(encodeEndFrame());
                    return;
                  }

                  for (let i = 1; i < maxPollAttempts; i++) {
                    await sleep(pollIntervalMs, streamAbort.signal);
                    const step = await pollOnce(streamAbort.signal);
                    if (step.type === 'auth_error') {
                      skipCleanup = true;
                      throw step.error;
                    }
                    if (step.delta) {
                      controller.enqueue(encodeDeltaFrame(step.delta));
                    }
                    if (step.type === 'failed') {
                      throw step.error;
                    }
                    if (step.type === 'completed') {
                      controller.enqueue(encodeEndFrame());
                      completed = true;
                      return;
                    }
                  }

                  if (!completed) {
                    throw new UpstreamHttpError(
                      `等待 Today AI 回复超时 (${(maxPollAttempts * pollIntervalMs) / 1000}s)`,
                      { status: 504, signIn: 'kept' }
                    );
                  }
                } catch (err) {
                  terminated = true;
                  if (!streamAbort.signal.aborted || signal?.aborted) {
                    try {
                      controller.error(err);
                    } catch {}
                  }
                } finally {
                  signal?.removeEventListener?.('abort', onOuterAbort);
                  if (!skipCleanup) {
                    await runCleanupOnce();
                  }
                  if (!terminated && controller.desiredSize !== null) {
                    try {
                      controller.close();
                    } catch {}
                  }
                }
              },
              cancel() {
                streamAbort.abort(createAbortError());
              },
            });

            return new Response(stream, {
              status: 200,
              headers: {
                'content-type': 'text/event-stream; charset=utf-8',
                'cache-control': 'no-cache',
              },
            });
          },
        };
      },
    },

    async usage() {
      return { plan: 'Today AI (Web)', windows: [] };
    },

    provider: {
      id: PROVIDER,
      async models(provider) {
        return provider.models;
      },
    },
  };
};
