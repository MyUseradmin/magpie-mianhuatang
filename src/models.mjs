import {
  API_BASE,
  REQUEST_TIMEOUT_MS,
  requestJson,
} from "./client.mjs";

const FELL_BACK = Symbol.for("magpie.fellBack");
const FELL_BACK_WHY = Symbol.for("magpie.fellBackWhy");

const FALLBACK_IDS = Object.freeze([
  "claude-haiku-5-5",
  "claude-opus-5-5",
  "claude-sonnet-5-5",
]);

const NON_CHAT_MODEL =
  /(?:^|[-_/.])(?:embed|embedding|rerank|moderation|whisper|tts|transcri|speech|audio|video|sora|veo|imagen|dall-?e|flux|image|banana|seedream|kling|runway|music|voice|realtime|omni)(?:$|[-_/.])/i;

function nameFromId(id) {
  return String(id)
    .split("/")
    .pop()
    .replace(/-(\d+)-(\d+)(?=-|$)/g, "-$1.$2")
    .split(/[-_]/)
    .filter(Boolean)
    .map((part) => {
      if (/^gpt$/i.test(part)) return "GPT";
      if (/^glm$/i.test(part)) return "GLM";
      if (/^qwen/i.test(part)) return part.replace(/^qwen/i, "Qwen");
      if (/^kimi$/i.test(part)) return "Kimi";
      if (/^deepseek$/i.test(part)) return "DeepSeek";
      if (/^grok$/i.test(part)) return "Grok";
      return /^[a-z]/.test(part) ? part[0].toUpperCase() + part.slice(1) : part;
    })
    .join(" ");
}

function modelTraits(id) {
  const key = String(id).toLowerCase();
  const reasoning =
    /(?:^|[/\-_.])(?:o[134](?:-|$)|gpt-5|gpt-6|r1|qwq)|reason|thinking/.test(
      key,
    );
  const vision =
    /(?:gpt-4o|gpt-4\.1|gpt-5|gpt-6|claude|gemini|vision|qwen[^/]*vl|glm[^/]*v|grok[^/]*vision|pixtral|llava|internvl|minicpm[^/]*v)/.test(
      key,
    );
  const toolcall =
    /(?:^|[-_/.])(?:gpt-|o[134](?:-|$)|claude|gemini|qwen|glm|deepseek|grok|kimi|moonshot|minimax|mistral|mixtral)/.test(
      key,
    );
  const temperature = !/(?:^|[/\-_.])(?:o[134](?:-|$)|gpt-5(?:-|$)|gpt-6(?:[-.]|$))/.test(
    key,
  );
  return { reasoning, vision, toolcall, temperature };
}

export function modelEntry(id) {
  const traits = modelTraits(id);
  return {
    id,
    name: nameFromId(id),
    api: { id, url: API_BASE, npm: "@ai-sdk/openai-compatible" },
    status: "active",
    cost: { input: 0, output: 0, cache: { read: 0, write: 0 } },
    limit: { context: 0, output: 0 },
    modalities: {
      input: traits.vision ? ["text", "image"] : ["text"],
      output: ["text"],
    },
    capabilities: {
      temperature: traits.temperature,
      reasoning: traits.reasoning,
      toolcall: traits.toolcall,
      attachment: traits.vision,
      input: {
        text: true,
        image: traits.vision,
        audio: false,
        video: false,
        pdf: false,
      },
      output: {
        text: true,
        image: false,
        audio: false,
        video: false,
        pdf: false,
      },
    },
  };
}

function isChatModelId(id) {
  const value = String(id ?? "").trim();
  if (!value || value.length > 200 || !/^[A-Za-z0-9._:/@+-]+$/.test(value)) {
    return false;
  }
  return !NON_CHAT_MODEL.test(value);
}

function normalizeIds(items) {
  const ids = [];
  const seen = new Set();
  for (const item of Array.isArray(items) ? items : []) {
    const id = String(
      typeof item === "string"
        ? item
        : item?.id ?? item?.model_name ?? item?.name ?? "",
    ).trim();
    if (!isChatModelId(id) || seen.has(id)) continue;
    seen.add(id);
    ids.push(id);
    if (ids.length >= 500) break;
  }
  return ids;
}

export function modelsFromIds(ids, reason = "") {
  const models = Object.fromEntries(
    (Array.isArray(ids) ? ids : []).map((id) => [id, modelEntry(id)]),
  );
  if (reason) {
    models[FELL_BACK] = true;
    models[FELL_BACK_WHY] = reason;
  }
  return models;
}

export function fallbackModels(reason = "") {
  return modelsFromIds(FALLBACK_IDS, reason);
}

export async function fetchModelIds({
  key,
  fetchImpl = fetch,
  signal,
  timeoutMs = REQUEST_TIMEOUT_MS,
} = {}) {
  const result = await requestJson(fetchImpl, `${API_BASE}/models`, {
    headers: { authorization: `Bearer ${key}` },
    signal,
    timeoutMs,
    secrets: [key],
  });
  const raw = Array.isArray(result.payload?.data)
    ? result.payload.data
    : Array.isArray(result.payload?.models)
      ? result.payload.models
      : Array.isArray(result.payload)
        ? result.payload
        : null;
  if (!raw) {
    const error = new Error("棉花糖模型目录响应格式无效");
    error.code = "MODEL_CATALOG_INVALID";
    throw error;
  }
  const ids = normalizeIds(raw);
  if (!ids.length) {
    const error = new Error("棉花糖模型目录为空");
    error.code = "MODEL_CATALOG_EMPTY";
    throw error;
  }
  return ids;
}

export const _test = {
  FALLBACK_IDS,
  FELL_BACK,
  FELL_BACK_WHY,
  NON_CHAT_MODEL,
  isChatModelId,
  nameFromId,
  modelTraits,
  normalizeIds,
};

