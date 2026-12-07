// AI 판정의 검증·강등·병합·비용 집계 (신뢰성 원칙 1·2·4·6) — 네트워크 호출이 없는 순수 계산만 둔다.
// AI 출력은 판정이 아니라 판정 초안 + 근거 인용 — 근거 없는 충족/미충족은
// validateJudgments가 사후에 '판단불가'로 강등하고, 누락 항목은 '판단불가'로 채운다.
// 실제 호출(suggestFeatures·judgeItems)은 reviewAiClient.js 에 있다 — Anthropic SDK 와 zod 가 첫 화면
// 스크립트의 절반을 넘게 차지하므로, 심사자가 AI 를 실제로 쓸 때만 내려받도록 파일을 나눴다.
import { redactSecrets } from './redact.js'

export const DEFAULT_MODEL = 'claude-opus-5-5'
// 가격은 USD / 100만 토큰 (2026-11 기준 공식 단가). 캐시 쓰기는 입력의 1.25배.
// 선택 목록은 현행 세대만 둔다. 세 모델 모두 안전 분류기의 거부가 있을 수 있어, 거부되면 서버가
// 대체 모델로 이어 답하도록 fallbacks를 켠다 (심사 도중 코드 속 공격 문자열 때문에 끊기는 일을 줄인다).
export const MODEL_OPTIONS = [
  { id: 'claude-opus-5-5', label: 'Claude Opus 5.5 (기본 — 정밀 심사)', input: 4, output: 20, cacheRead: 0.2, fallbacks: true },
  { id: 'claude-sonnet-5-5', label: 'Claude Sonnet 5.5 (빠른 심사 — 저비용)', input: 2, output: 10, cacheRead: 0.1, fallbacks: true },
  { id: 'claude-fable-5-2', label: 'Claude Fable 5.2 (최고 정밀 — 기본의 2배 비용)', input: 8, output: 40, cacheRead: 0.2, fallbacks: true },
]

// 비용 추정용 단가표 — 대체 모델이 답했거나 예전에 쓰던 모델로 기록된 호출도 제 단가로 매긴다.
const PRICE_TABLE = [
  ...MODEL_OPTIONS,
  { id: 'claude-fable-5-1', input: 10, output: 50, cacheRead: 0.25 },
  { id: 'claude-opus-5', input: 5, output: 25, cacheRead: 0.5 },
  { id: 'claude-sonnet-5', input: 2, output: 10, cacheRead: 0.2 },
  { id: 'claude-opus-4-8', input: 5, output: 25, cacheRead: 0.5 },
  { id: 'claude-haiku-4-5', input: 1, output: 5, cacheRead: 0.1 },
]

// 목록에서 빠진 모델의 후속 모델 — 브라우저에 저장된 예전 선택을 같은 등급의 현행 모델로 옮긴다.
const SUCCESSOR = { 'claude-fable-5-1': 'claude-fable-5-2', 'claude-fable-5': 'claude-fable-5-2' }

// 브라우저에 저장된 예전 선택(claude-opus-5 등)이 목록에서 빠졌으면 후속 모델로, 없으면 기본 모델로 옮긴다.
export function resolveModel(id) {
  if (MODEL_OPTIONS.some((o) => o.id === id)) return id
  return Object.hasOwn(SUCCESSOR, id) ? SUCCESSOR[id] : DEFAULT_MODEL
}

const VALID_VERDICTS = new Set(['ok', 'fail', 'needs_human', 'na'])
// 인용이 이보다 짧으면 근거로 인정하지 않는다 — "import React" 같은 흔한 조각으로 통과하는 것을 막는다.
const MIN_QUOTE_LENGTH = 8

export function extractJson(text) {
  const fenced = text.match(/```(?:json)?\s*([\s\S]*?)```/)
  const candidate = fenced ? fenced[1] : text
  const start = candidate.indexOf('{')
  const end = candidate.lastIndexOf('}')
  if (start === -1 || end <= start) throw new Error('AI 응답에서 JSON을 찾지 못했어요.')
  return JSON.parse(candidate.slice(start, end + 1))
}

const normalize = (s) => String(s).replace(/\s+/g, ' ').trim()
const normalizePath = (p) => String(p || '').replace(/\\/g, '/').replace(/^\.?\//, '').trim()

// AI가 지목한 파일 안에서만 인용을 대조한다 — 다른 파일에 우연히 있는 문자열로는 통과 못 한다.
// 정확한 경로가 우선이고, 파일명만 준 경우는 후보가 하나일 때만 인정한다 (admin/config.js vs student/config.js 혼동 방지).
export function filesNamedBy(files, name) {
  const n = normalizePath(name)
  if (!n) return []
  const exact = files.filter((f) => f.path === n)
  if (exact.length > 0) return exact
  const loose = files.filter((f) => f.path.endsWith('/' + n) || n.endsWith('/' + f.path))
  return loose.length === 1 ? loose : []
}

// 인용 대조용 텍스트 색인 — AI는 마스킹된 코드를 보므로 원문과 마스킹본 양쪽에서 찾는다 (없으면
// 비밀키·비밀번호가 있는 바로 그 줄의 인용이 항상 기각되어 S-password-storage 같은 항목이 미충족이 될 수 없다).
export function makeTextIndex() {
  const cache = new Map()
  return (f) => {
    let entry = cache.get(f)
    if (!entry) {
      entry = { raw: normalize(f.text), masked: normalize(redactSecrets(f.text)) }
      cache.set(f, entry)
    }
    return entry
  }
}

export function quoteVerified(evidence, files, textOf = makeTextIndex()) {
  const q = normalize(evidence.quote)
  if (q.length < MIN_QUOTE_LENGTH) return false
  const candidates = filesNamedBy(files, evidence.file)
  if (candidates.length === 0) return false
  return candidates.some((f) => {
    const t = textOf(f)
    return t.raw.includes(q) || t.masked.includes(q)
  })
}

// 규칙 스캔이 위반 후보를 찾은 항목 id 집합 (심각·경고만) — AI의 '충족'과 충돌하면 심사자 확인으로 넘긴다.
export function scanHitItems(scanFindings = []) {
  return new Set(scanFindings.filter((f) => f.rule.severity !== 'info' && f.rule.ruleFor).map((f) => f.rule.ruleFor))
}

/**
 * 원칙 1·2의 실체. raw: AI가 준 { judgments: [{id, verdict, reason, evidence:[{file, quote}]}] }
 * items: 적용 대상 aiVerifiable 루브릭 항목들. files: 로드된 원본 파일.
 * opts.scanHits: 규칙 스캔 위반 후보 항목 id 집합, opts.textOf: 인용 대조 색인(묶음 간 공유용).
 * returns { judgments: {id: {verdict, reason, evidence, demoted?}}, demoted: [id], filled: [id] }
 */
export function validateJudgments(raw, items, files, opts = {}) {
  const textOf = opts.textOf || makeTextIndex()
  const scanHits = opts.scanHits || new Set()
  const byId = new Map()
  for (const j of raw?.judgments || []) {
    if (j && typeof j.id === 'string') byId.set(j.id, j)
  }

  const judgments = {}
  const demoted = []
  const filled = []
  const demote = (item, reason, evidence = []) => {
    judgments[item.id] = { verdict: 'needs_human', reason, evidence, demoted: true }
    demoted.push(item.id)
  }

  for (const item of items) {
    const j = byId.get(item.id)
    if (!j || !VALID_VERDICTS.has(j.verdict)) {
      judgments[item.id] = { verdict: 'needs_human', reason: 'AI 응답에서 누락되어 판단불가로 채움 (원칙 2)', evidence: [] }
      filled.push(item.id)
      continue
    }
    const evidence = (Array.isArray(j.evidence) ? j.evidence : [])
      .filter((e) => e && typeof e.quote === 'string')
      .map((e) => ({ file: String(e.file || ''), quote: e.quote }))
    const aiReason = j.reason || '없음'

    if (j.verdict === 'needs_human') {
      judgments[item.id] = { verdict: 'needs_human', reason: String(j.reason || ''), evidence }
      continue
    }

    // 필수 항목의 '해당없음'은 AI 혼자 결정할 수 없다 — 전부 해당없음으로 몰아 합격 후보를 만드는
    // 우회를 막기 위해 심사자 확인(판단불가)으로 내린다.
    if (j.verdict === 'na' && item.type === 'required') {
      demote(item, `필수 항목의 '해당없음'은 심사자 확인이 필요합니다 (원칙 3). AI 사유: ${aiReason}`, evidence)
      continue
    }

    // ok · fail · (점수 항목의) na 모두 코드 인용이 있어야 한다 — 적용 조건이 켜진 항목을 근거 없이
    // '해당없음'으로 치우는 것도 근거 없는 '충족'과 같은 우회다.
    const verified = evidence.filter((e) => quoteVerified(e, files, textOf))
    if (verified.length === 0) {
      demote(item, `근거 인용이 없거나 지목한 파일에서 확인되지 않아 판단불가로 강등 (원칙 1). AI 사유: ${aiReason}`)
      continue
    }

    // 결정적 규칙이 이 항목의 위반 후보를 찾았는데 AI가 '충족'이라 하면, 인용의 존재만으로는 상충을 풀 수 없다.
    if (j.verdict === 'ok' && scanHits.has(item.id)) {
      demote(item, `자동 규칙 스캔이 이 항목의 위반 후보를 찾았는데 AI는 충족이라 답함 — 스캔 결과와 대조해 심사자가 확인 (원칙 1). AI 사유: ${aiReason}`, verified)
      continue
    }
    judgments[item.id] = { verdict: j.verdict, reason: String(j.reason || ''), evidence: verified }
  }

  return { judgments, demoted, filled }
}

// 분할 분석 병합 (원칙 8 개정) — 여러 묶음의 검증된 판정을 항목별로 보수적으로 합친다.
// 검증(validateJudgments)을 통과한 fail/ok는 반드시 실제 코드 인용을 갖고 있으므로
// fail(위반 증거 발견) > ok(충족 증거 발견) > needs_human > na 순으로 병합해도 안전하다.
export function mergeJudgments(chunkResults, items) {
  if (chunkResults.length === 1) return chunkResults[0]
  const judgments = {}
  const demoted = []
  const filled = []

  for (const item of items) {
    const entries = chunkResults.map((r) => r.judgments[item.id]).filter(Boolean)
    const pick = (v) => entries.filter((e) => e.verdict === v)
    const fails = pick('fail')
    const oks = pick('ok')
    const nhs = pick('needs_human')

    if (fails.length > 0) {
      judgments[item.id] = { verdict: 'fail', reason: fails[0].reason, evidence: fails.flatMap((e) => e.evidence) }
    } else if (oks.length > 0) {
      judgments[item.id] = { verdict: 'ok', reason: oks[0].reason, evidence: oks.flatMap((e) => e.evidence) }
    } else if (nhs.length > 0) {
      judgments[item.id] = nhs.find((e) => e.demoted) || nhs[0]
    } else {
      judgments[item.id] = { verdict: 'na', reason: entries[0]?.reason || '', evidence: [] }
    }
    // 강등·채움 집계는 최종 판정과 무관하게 남긴다 — 검증이 한 번이라도 인용을 기각했다는 사실은 고지 대상이다.
    if (chunkResults.some((r) => r.demoted.includes(item.id))) demoted.push(item.id)
    if (chunkResults.every((r) => r.filled.includes(item.id))) filled.push(item.id)
  }
  return { judgments, demoted, filled }
}

// 보호 수준은 AI가 아니라 코드가 결정한다 — 기능 플래그에서 결정적으로 도출.
export function deriveProtectionLevel(features = {}) {
  if (features.collectsSensitiveInfo || features.hasAssessmentOrCompetition) return 'L2'
  if (features.collectsPersonalInfo || features.handlesRealData) return 'L1'
  return 'L0'
}

export const PROTECTION_LEVELS = {
  L0: { label: 'L0 공통 기본선', plain: '모든 앱에 예외 없이 적용되는 최소선' },
  L1: { label: 'L1 개인정보 보호선', plain: '학생 정보를 수집하는 앱에 적용' },
  L2: { label: 'L2 민감·공정성 보호선', plain: '민감정보 또는 평가·경쟁 기능이 있는 앱에 적용' },
}

// ── 비용 집계 (심사 1건의 API 비용을 보고서에 정직하게 표시하기 위한 재료) ──
export function emptyUsage() {
  return { calls: 0, input: 0, output: 0, cacheRead: 0, cacheWrite: 0, costUsd: 0, model: null }
}

// 응답의 model 필드로 단가를 찾는다 — 대체 모델(fallback)로 답한 호출을 요청 모델 단가로 매기지 않게.
export function priceFor(modelId) {
  const id = String(modelId || '')
  return PRICE_TABLE.find((o) => o.id === id)
    || PRICE_TABLE.find((o) => id.startsWith(o.id))
    || PRICE_TABLE.find((o) => /fable|mythos/.test(id) && /fable/.test(o.id))
    || PRICE_TABLE.find((o) => /sonnet/.test(id) && /sonnet/.test(o.id))
    || PRICE_TABLE.find((o) => o.id === DEFAULT_MODEL)
}

export function estimateCost(usage, modelId) {
  const m = priceFor(modelId)
  const input = usage.input_tokens || 0
  const output = usage.output_tokens || 0
  const cacheRead = usage.cache_read_input_tokens || 0
  const cacheWrite = usage.cache_creation_input_tokens || 0
  return (input * m.input + cacheWrite * m.input * 1.25 + cacheRead * m.cacheRead + output * m.output) / 1e6
}

export function addUsage(acc, usage, modelId) {
  return {
    calls: acc.calls + 1,
    input: acc.input + (usage.input_tokens || 0),
    output: acc.output + (usage.output_tokens || 0),
    cacheRead: acc.cacheRead + (usage.cache_read_input_tokens || 0),
    cacheWrite: acc.cacheWrite + (usage.cache_creation_input_tokens || 0),
    costUsd: acc.costUsd + estimateCost(usage, modelId),
    model: modelId,
  }
}
