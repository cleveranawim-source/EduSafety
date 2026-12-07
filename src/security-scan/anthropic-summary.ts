import Anthropic from "@anthropic-ai/sdk";
import { zodOutputFormat } from "@anthropic-ai/sdk/helpers/zod";
import { z } from "zod/v4";
import type { SecurityScanSummarizer, SecuritySummaryOutput } from "./service.js";

// 현행 세대가 앞, 이전 세대가 뒤. 이전 세대 ID 는 예전 화면·스크립트가 보내는 값을 계속 받기 위해
// 남겨 두되(아직 제공되는 모델이다) 선택 목록(ANTHROPIC_MODELS)에는 내보내지 않는다.
export const ANTHROPIC_MODEL_IDS = [
  "claude-sonnet-5-5",
  "claude-haiku-5-5",
  "claude-opus-5-5",
  "claude-fable-5-2",
  "claude-sonnet-5",
  "claude-haiku-4-5-20251001",
  "claude-opus-5",
  "claude-fable-5-1",
] as const;

export type AnthropicModelId = (typeof ANTHROPIC_MODEL_IDS)[number];

export const DEFAULT_ANTHROPIC_MODEL: AnthropicModelId = "claude-sonnet-5-5";

export const ANTHROPIC_MODELS: readonly {
  readonly id: AnthropicModelId;
  readonly label: string;
}[] = [
  { id: "claude-sonnet-5-5", label: "Claude Sonnet 5.5 · 균형형" },
  { id: "claude-haiku-5-5", label: "Claude Haiku 5.5 · 빠른 분석 (최저 비용)" },
  { id: "claude-opus-5-5", label: "Claude Opus 5.5 · 정밀 분석 (비용 2배)" },
  { id: "claude-fable-5-2", label: "Claude Fable 5.2 · 최고 정밀 (비용 4배)" },
];

// 요약 본문은 길어야 수백 토큰이지만, 현행 모델은 생각(thinking)을 끌 수 없고 그 토큰도 max_tokens 에
// 포함된다. 한도가 본문 크기에 딱 맞으면 생각만 하다 잘려(stop_reason: max_tokens) 요약이 통째로 버려진다.
export const ANTHROPIC_SUMMARY_MAX_TOKENS = 2_048;

export const ANTHROPIC_SUMMARY_TIMEOUT_MS = 20_000;

const structuredSummarySchema = z.strictObject({
  overview: z.string(),
  priority_actions: z.array(z.string()).max(3),
});

const validatedSummarySchema = z.strictObject({
  overview: z.string().trim().min(1).max(700),
  priority_actions: z.array(z.string().trim().min(1).max(300)).max(3),
});

export interface AnthropicSecuritySummarizerOptions {
  readonly apiKey: string;
  readonly model: AnthropicModelId;
  readonly fetch?: typeof globalThis.fetch;
}

export function createAnthropicSecuritySummarizer(
  options: AnthropicSecuritySummarizerOptions,
): SecurityScanSummarizer {
  const client = new Anthropic({
    apiKey: options.apiKey,
    timeout: ANTHROPIC_SUMMARY_TIMEOUT_MS,
    maxRetries: 0,
    ...(options.fetch === undefined ? {} : { fetch: options.fetch }),
  });

  return async (input, signal): Promise<SecuritySummaryOutput> => {
    const activeFindings = input.findings.filter(({ status }) => status !== "pass");
    const allowedActions = new Set(activeFindings.map(({ remediation }) => remediation));
    const evidence = {
      deterministicRiskLevel: input.riskLevel,
      activeFindings: activeFindings.map(({ id, severity, remediation }) => ({
        id,
        severity,
        remediation,
      })),
    };

    const response = await client.messages.parse(
      {
        model: options.model,
        max_tokens: ANTHROPIC_SUMMARY_MAX_TOKENS,
        metadata: { user_id: input.safetyIdentifier },
        system:
          "당신은 방어 목적의 웹 보안 검토자입니다. 제공된 결정론적 개선 항목만 설명하고 새로운 취약점을 추측하지 마세요. 공격 절차나 페이로드를 제공하지 말고 한국어로 간결하게 작성하세요. priority_actions의 각 항목은 입력의 remediation 문자열 중 하나를 수정 없이 그대로 복사하세요.",
        messages: [{ role: "user", content: JSON.stringify(evidence) }],
        // 현행 모델은 thinking을 끌 수 없다(400) — 대신 effort로 깊이를 낮춘다. effort 를 받지 않는 것은 Haiku 4.5 뿐이다.
        output_config: {
          format: zodOutputFormat(structuredSummarySchema),
          ...(options.model.startsWith("claude-haiku-4-5") ? {} : { effort: "low" as const }),
        },
      },
      signal === undefined ? undefined : { signal },
    );

    if (response.stop_reason !== "end_turn" || response.parsed_output === null) {
      throw new Error("Anthropic summary did not complete with structured output");
    }
    const generated = validatedSummarySchema.parse(response.parsed_output);
    if (generated.priority_actions.some((action) => !allowedActions.has(action))) {
      throw new Error("Anthropic summary returned an action outside the deterministic remediation set");
    }
    return {
      overview: generated.overview,
      priorityActions: generated.priority_actions,
    };
  };
}
