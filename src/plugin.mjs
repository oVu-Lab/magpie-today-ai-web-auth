import crypto from 'node:crypto';
import { findTodayAiBrowserSession } from './browser-cookie.mjs';

export const PROVIDER = 'today-ai';
export const NAME = 'Today AI (Web)';
export const DEFAULT_ORIGIN = 'https://today.ai';

export const MODELS = {
  'today-default': { id: 'today-default', name: 'Today AI (Auto / Sunny)', limit: { context: 128000, output: 16384 } },
  'gpt-6-luna': { id: 'gpt-6-luna', name: 'GPT-6 Luna (1x)', limit: { context: 128000, output: 16384 } },
  'gpt-6.1-sol': { id: 'gpt-6.1-sol', name: 'GPT-6.1 Sol (Pro 6x)', limit: { context: 128000, output: 16384 } },
  'claude-sonnet-5-5': { id: 'claude-sonnet-5-5', name: 'Claude Sonnet 5.5 (Pro 8x)', limit: { context: 200000, output: 16384 } },
  'claude-opus-5-5': { id: 'claude-opus-5-5', name: 'Claude Opus 5.5 (Pro 16x)', limit: { context: 200000, output: 16384 } },
  'deepseek-v4.1-flash': { id: 'deepseek-v4.1-flash', name: 'DeepSeek V4.1 Flash (1x)', limit: { context: 128000, output: 16384 } },
  'qwen3.8-flash': { id: 'qwen3.8-flash', name: 'Qwen3.8 Flash (1x)', limit: { context: 128000, output: 16384 } },
  'glm-5.3-flash': { id: 'glm-5.3-flash', name: 'GLM 5.3 Flash (1x)', limit: { context: 128000, output: 16384 } },
};

const UA = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36';

function buildCookieHeader(sessionToken) {
  if (!sessionToken) return '';
  return sessionToken.includes('__Secure-better-auth.session_token=')
    ? sessionToken
    : `__Secure-better-auth.session_token=${sessionToken}`;
}

function normalizeContent(content) {
  if (typeof content === 'string') return content;
  if (Array.isArray(content)) {
    return content.map((p) => (typeof p === 'string' ? p : p?.text || '')).filter(Boolean).join('\n');
  }
  return String(content ?? '');
}

function buildPromptText(messages) {
  const valid = (messages || []).filter((m) => m && normalizeContent(m.content).trim());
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

async function resolveBearerJwt(origin, authState) {
  const now = Date.now();
  if (authState.jwt && authState.jwtExp && authState.jwtExp > now + 60_000) {
    return authState.jwt;
  }

  if (!authState.sessionToken) {
    const found = await findTodayAiBrowserSession();
    if (found?.sessionToken) authState.sessionToken = found.sessionToken;
  }

  const sessionToken = authState.sessionToken;
  if (!sessionToken) {
    throw new Error('Today AI 未登录，请在浏览器登录 https://today.ai 后重试');
  }

  if (sessionToken.startsWith('eyJ')) return sessionToken;

  const res = await fetch('https://auth.today.ai/api/auth/token', {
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
    const errBody = (await res.text()).slice(0, 120);
    throw new Error(`刷新 Today AI JWT 失败 (HTTP ${res.status}): ${errBody}`);
  }

  const data = await res.json();
  if (!data?.token) {
    throw new Error('刷新 Today AI JWT 失败: 响应缺少 token 字段');
  }

  authState.jwt = data.token;
  authState.jwtExp = now + 50 * 60_000;
  return data.token;
}

async function cleanupConversationMessages(origin, headers, conversationId, messageIds) {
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
    // 清理失败不影响主对话返回
  }
}

export const server = async (_input, _options) => {
  const origin = _options?.origin ?? DEFAULT_ORIGIN;
  const authState = { sessionToken: '', jwt: '', jwtExp: 0, lastModel: '', activeCount: 0, pendingCleanup: new Set(), cleanupConvId: '' };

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
          type: 'oauth',
          label: 'Sign in with Browser (自动读取 Chrome / Arc / Brave 登录态)',
          async authorize() {
            return {
              url: `${origin}/today`,
              instructions:
                '正在自动扫描本机浏览器中的 today.ai 登录 Cookie。\n' +
                '若 macOS 弹出钥匙串授权框，请输入设备密码并点击「始终允许」（仅首次需要）；不想授权可改用下方手动粘贴模式。',
              method: 'auto',
              async callback() {
                const found = await findTodayAiBrowserSession();
                if (!found) {
                  return {
                    type: 'failed',
                    error: '未在本机浏览器读取到 today.ai 登录态，请先在 Chrome 登录 https://today.ai 或使用手动粘贴模式。',
                  };
                }
                authState.sessionToken = found.sessionToken;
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
        },
        {
          type: 'api',
          label: 'Paste Session Cookie / Token (无需钥匙串授权，手动粘贴)',
          async authorize(inputs) {
            const raw = (inputs?.key || inputs?.token || '').trim();
            if (!raw) return { type: 'failed', error: '输入不能为空' };
            authState.sessionToken = raw;
            return {
              type: 'success',
              provider: PROVIDER,
              access: raw,
              key: raw,
            };
          },
        },
      ],

      async loader(getAuth) {
        const syncAuth = async () => {
          const s = await getAuth();
          const saved = s?.access || s?.refresh || s?.key;
          if (saved) authState.sessionToken = saved;
        };
        await syncAuth();

        return {
          apiKey: 'today-ai-web',
          async fetch(_url, init) {
            await syncAuth();
            const body = init?.body ? JSON.parse(init.body) : {};
            const messages = body.messages || [];
            const streaming = body.stream !== false;
            const modelId = body.model || 'today-default';

            const jwt = await resolveBearerJwt(origin, authState);
            const cookie = buildCookieHeader(authState.sessionToken);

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

            // 1. 切换模型（若指定了非默认模型）
            if (modelId && modelId !== 'today-default' && modelId !== authState.lastModel) {
              const optionId = modelId.startsWith('model.') ? modelId : `model.${modelId}`;
              const selRes = await fetch(`${origin}/api/cloud/v1/model-services/selection`, {
                method: 'PUT',
                headers: commonHeaders,
                body: JSON.stringify({ optionId }),
              });
              if (selRes.ok) authState.lastModel = modelId;
            }

            // 2. 投递消息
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
            if (postJson?.canonicalMessage?.id) trackedIds.add(postJson.canonicalMessage.id);

            // 3. 轮询规范历史接口并转为 OpenAI SSE，结束后自动删除本轮消息
            const encoder = new TextEncoder();
            const chatId = `chatcmpl-${crypto.randomUUID()}`;
            const created = Math.floor(Date.now() / 1000);

            const stream = new ReadableStream({
              async start(controller) {
                authState.activeCount += 1;
                let sentLen = 0;
                try {
                  for (let i = 0; i < 90; i++) {
                    await new Promise((r) => setTimeout(r, 400));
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
                      if (m.clientMessageId === clientMessageId || (m.originClientMessageId === clientMessageId || (Array.isArray(m.originClientMessageIds) && m.originClientMessageIds.includes(clientMessageId)))) {
                        if (m.id) trackedIds.add(m.id);
                      }
                    }

                    const reply = [...items]
                      .reverse()
                      .find(
                        (m) =>
                          m.role === 'assistant' &&
                          (m.originClientMessageId === clientMessageId || (Array.isArray(m.originClientMessageIds) && m.originClientMessageIds.includes(clientMessageId))) &&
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

                      if (reply.isFinal === true || reply.state === 'completed' || reply.state === 'failed') {
                        const endFrame = JSON.stringify({
                          id: chatId,
                          object: 'chat.completion.chunk',
                          created,
                          model: modelId,
                          choices: [{ index: 0, delta: {}, finish_reason: 'stop' }],
                        });
                        controller.enqueue(encoder.encode(`data: ${endFrame}\n\ndata: [DONE]\n\n`));
                        return;
                      }
                    }
                  }
                  controller.enqueue(encoder.encode('data: [DONE]\n\n'));
                } finally {
                  for (const id of trackedIds) authState.pendingCleanup.add(id);
                  if (conversationId) authState.cleanupConvId = conversationId;
                  authState.activeCount = Math.max(0, authState.activeCount - 1);
                  if (authState.activeCount === 0 && authState.pendingCleanup.size > 0) {
                    const ids = [...authState.pendingCleanup];
                    authState.pendingCleanup.clear();
                    await cleanupConversationMessages(origin, commonHeaders, authState.cleanupConvId, ids);
                  }
                  controller.close();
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