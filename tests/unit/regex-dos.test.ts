import { describe, expect, it } from "vitest";
import { findWildcardCorsOffsets } from "../../src/analysis/evaluators.js";
import { scriptElements } from "../../src/security-scan/service.js";

// 고치기 전 정규식 — 결과가 같은지 대조하는 기준으로만 쓴다 (작은 입력에서만 실행).
const ORIGINAL_CORS_PATTERN =
  /(?:Access-Control-Allow-Origin["']?\s*[:=]\s*["']\*|\bcors\s*\(\s*\{[^}]*origin\s*:\s*["']\*)/gis;
const ORIGINAL_SCRIPT_PATTERN = /<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi;

// 재현 가능한 난수 (테스트가 실패하면 같은 입력으로 다시 볼 수 있게).
function seededRandom(seed: number): () => number {
  let state = seed;
  return () => {
    state = (state * 1_664_525 + 1_013_904_223) >>> 0;
    return state / 0x1_0000_0000;
  };
}

function randomText(random: () => number, tokens: readonly string[], maxTokens: number): string {
  const count = Math.floor(random() * maxTokens);
  let text = "";
  for (let index = 0; index < count; index += 1) {
    text += tokens[Math.floor(random() * tokens.length)] ?? "";
  }
  return text;
}

function elapsedMs(run: () => void): number {
  const started = performance.now();
  run();
  return performance.now() - started;
}

// 제곱 시간이면 이 크기에서 수 초~수십 초가 걸린다. 선형이면 수 ms 다.
const TIME_BUDGET_MS = 1_500;

describe("wildcard CORS detection", () => {
  const tokens = [
    "cors", "cors(", "cors({", "cors ( {", " ", "\n", "{", "}", "(", ")", "origin", "origin:", "origin : ",
    "'*'", '"*"', "'https://a.example'", "Access-Control-Allow-Origin", "Access-Control-Allow-Origin: '*'",
    '"Access-Control-Allow-Origin": "*"', ":", "=", "'", "*", "x", "Cors({", "ORIGIN: '*'", "mycors({", ";",
  ];

  it("finds the same match offsets as the original pattern", () => {
    const random = seededRandom(20_261_207);
    for (let round = 0; round < 4_000; round += 1) {
      const content = randomText(random, tokens, 24);
      const expected = [...content.matchAll(ORIGINAL_CORS_PATTERN)].map((match) => match.index);
      expect(findWildcardCorsOffsets(content), JSON.stringify(content)).toEqual(expected);
    }
  });

  it("matches the documented shapes", () => {
    expect(findWildcardCorsOffsets("app.use(cors({ origin: '*' }))")).toEqual([8]);
    expect(findWildcardCorsOffsets("res.setHeader('Access-Control-Allow-Origin', '*')")).toEqual([]);
    expect(findWildcardCorsOffsets('{"Access-Control-Allow-Origin": "*"}')).toEqual([2]);
    expect(findWildcardCorsOffsets("cors({ origin: allowed }); other({ origin: '*' })")).toEqual([]);
  });

  it("honours the match limit", () => {
    expect(findWildcardCorsOffsets("cors({origin:'*'})\n".repeat(50), 7)).toHaveLength(7);
  });

  it("stays linear on input that made the original pattern quadratic", () => {
    const hostile = [
      "cors({ ".repeat(40_000),
      `${"cors({ ".repeat(20_000)}${"origin ".repeat(20_000)}`,
      `cors({ ${"origin: ".repeat(40_000)}`,
      "Access-Control-Allow-Origin ".repeat(10_000),
    ];
    for (const content of hostile) {
      expect(elapsedMs(() => findWildcardCorsOffsets(content))).toBeLessThan(TIME_BUDGET_MS);
    }
  });
});

describe("script element extraction", () => {
  const tokens = [
    "<script", "<script>", "<script src='a.js'>", "</script>", "</script >", "</SCRIPT>", "<SCRIPT>", ">", "<",
    " ", "\n", "eval(x)", "<scripts>", "<div>", "</div>", "src=", "'", '"', "x",
  ];

  it("yields the same elements as the original pattern", () => {
    const random = seededRandom(7);
    for (let round = 0; round < 4_000; round += 1) {
      const html = randomText(random, tokens, 24);
      const expected = [...html.matchAll(ORIGINAL_SCRIPT_PATTERN)].map((match) => ({
        attributes: match[1] ?? "",
        body: match[2] ?? "",
      }));
      expect([...scriptElements(html)], JSON.stringify(html)).toEqual(expected);
    }
  });

  it("stays linear on unterminated script tags", () => {
    const size = 256 * 1024;
    for (const html of ["<script>".repeat(size / 8), "<script ".repeat(size / 8), "<script></script".repeat(size / 16)]) {
      expect(elapsedMs(() => [...scriptElements(html)])).toBeLessThan(TIME_BUDGET_MS);
    }
  });
});
