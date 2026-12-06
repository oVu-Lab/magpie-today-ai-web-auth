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
const MAX_POLL_ATTEMPTS = 480;
const POLL_INTERVAL_MS = 500;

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
    this.selectionQueues = new Map();
    this.lastSelectedOption = new Map();
  }

  async resolveJwt(origin, rawCredential) {
    const parsed = parseCredentialInput(rawCredential);
    if (parsed.kind === 'empty' || !parsed.value) {
      throw new Error('Today AI 未提供有效登录凭证，请先完成登录');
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
    });

    if (!res.ok) {
      const errBody = (await res.text()).slice(0, 160);
      throw new Error(`刷新 Today AI JWT 失败 (HTTP ${res.status}): ${errBody}`);
    }

    const data = await res.json();
    if (!data?.token) {
      throw new Error('刷新 Today AI JWT 失败: 响应缺少 token 字段');
    }

    this.jwtCache.set(fp, { jwt: data.token, exp: now + 50 * 60_000 });
    return data.token;
  }

  async runSerializedSelection(fp, fn) {
    const prev = this.selectionQueues.get(fp) ?? Promise.resolve();
    const next = prev.catch(() => {}).then(fn);
    this.selectionQueues.set(fp, next);
    try {
      return await next;
    } finally {
      if (this.selectionQueues.get(fp) === next) {
        this.selectionQueues.delete(fp);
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

function makeBrowserAuthMethod(origin, id, label, browserKey) {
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
            const authData = await getAuth();
            const rawSession = authData?.access || authData?.refresh || authData?.key || '';
            if (!rawSession) {
              throw new Error('Today AI 账号未登录，请先在插件认证中粘贴 Token 或选择指定浏览器登录');
            }

            const parsed = parseCredentialInput(rawSession);
            const sessionToken = parsed.value;
            const body = init?.body ? JSON.parse(init.body) : {};
            const messages = body.messages || [];
            const streaming = body.stream !== false;
            const modelId = body.model || 'today-default';

            const jwt = await pool.resolveJwt(origin, rawSession);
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

            if (targetOptionId !== 'model.auto') {
              await pool.runSerializedSelection(fp, async () => {
                if (pool.lastSelectedOption.get(fp) === targetOptionId) return;
                const selRes = await fetch(`${origin}/api/cloud/v1/model-services/selection`, {
                  method: 'PUT',
                  headers: commonHeaders,
                  body: JSON.stringify({ optionId: targetOptionId }),
                });
                if (!selRes.ok) {
                  const errText = (await selRes.text()).slice(0, 160);
                  throw new Error(`切换模型 ${modelId} 失败 (HTTP ${selRes.status}): ${errText}`);
                }
                pool.lastSelectedOption.set(fp, targetOptionId);
              });
            }

            const promptText = buildPromptText(messages);
            const clientMessageId = `00001${crypto.randomUUID().replace(/-/g, '').slice(0, 24).toUpperCase()}`;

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
            });

            if (!postRes.ok) {
              throw new Error(`Today AI 投递消息失败 (${postRes.status}): ${await postRes.text()}`);
            }

            const postJson = await postRes.json().catch(() => null);
            let conversationId = postJson?.canonicalMessage?.conversationId || '';
            const trackedIds = new Set();
            if (postJson?.canonicalMessage?.id) {
              trackedIds.add(postJson.canonicalMessage.id);
            }

            const encoder = new TextEncoder();
            const chatId = `chatcmpl-${crypto.randomUUID()}`;
            const created = Math.floor(Date.now() / 1000);

            const stream = new ReadableStream({
              async start(controller) {
                let sentLen = 0;
                let completed = false;
                try {
                  for (let i = 0; i < MAX_POLL_ATTEMPTS; i++) {
                    await new Promise((r) => setTimeout(r, POLL_INTERVAL_MS));
                    const listRes = await fetch(
                      `${origin}/api/cloud/v1/conversations/messages?isMainChat=true&limit=20`,
                      { method: 'GET', headers: commonHeaders }
                    );
                    if (!listRes.ok) continue;

                    const json = await listRes.json();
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

                    if (reply) {
                      const fullText = extractReplyText(reply);
                      if (fullText.length > sentLen) {
                        const delta = fullText.slice(sentLen);
                        sentLen = fullText.length;
                        const frame = JSON.stringify({
                          id: chatId,
                          object: 'chat.completion.chunk',
                          created,
                          model: modelId,
                          choices: [{ index: 0, delta: { content: delta }, finish_reason: null }],
                        });
                        controller.enqueue(encoder.encode(`data: ${frame}\n\n`));
                      }

                      if (reply.state === 'failed') {
                        throw new Error('Today AI 助手回复失败 (state: failed)');
                      }

                      if (reply.isFinal === true || reply.state === 'completed') {
                        const endFrame = JSON.stringify({
                          id: chatId,
                          object: 'chat.completion.chunk',
                          created,
                          model: modelId,
                          choices: [{ index: 0, delta: {}, finish_reason: 'stop' }],
                        });
                        controller.enqueue(encoder.encode(`data: ${endFrame}\n\ndata: [DONE]\n\n`));
                        completed = true;
                        return;
                      }
                    }
                  }

                  if (!completed) {
                    throw new Error(`等待 Today AI 回复超时 (${(MAX_POLL_ATTEMPTS * POLL_INTERVAL_MS) / 1000}s)`);
                  }
                } catch (err) {
                  controller.error(err);
                } finally {
                  await cleanupConversationMessages(
                    origin,
                    commonHeaders,
                    conversationId,
                    [...trackedIds],
                    deleteAfterTurn
                  );
                  if (controller.desiredSize !== null) {
                    try {
                      controller.close();
                    } catch {}
                  }
                }
              },
            });

            if (!streaming) {
              const raw = await new Response(stream).text();
              let text = '';
              for (const line of raw.split('\n')) {
                if (!line.startsWith('data: ') || line === 'data: [DONE]') continue;
                try {
                  const f = JSON.parse(line.slice(6));
                  text += f.choices?.[0]?.delta?.content ?? '';
                } catch {}
              }
              return new Response(
                JSON.stringify({
                  id: chatId,
                  object: 'chat.completion',
                  created,
                  model: modelId,
                  choices: [{ index: 0, message: { role: 'assistant', content: text }, finish_reason: 'stop' }],
                }),
                { status: 200, headers: { 'content-type': 'application/json' } }
              );
            }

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
