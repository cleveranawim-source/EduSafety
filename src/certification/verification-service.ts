import type { AppConfig } from "../config.js";
import { canonicalHash, canonicalJson } from "../lib/canonical-json.js";
import type { RepositorySourceProvider } from "../github/client.js";
import type { CertificationRepository, StoredBadge } from "../db/repository.js";
import type { CertificationPayload, RepositorySnapshot, VerificationStatus } from "../domain/types.js";
import { verifyAttestationSignature } from "./attestation.js";
import { calculateCriteriaHash, calculatePolicyHash, signedCriteriaFromResults } from "./policy.js";

export interface VerificationResult {
  readonly status: VerificationStatus;
  readonly integrityValid: boolean;
  readonly currentHead: string | null;
  readonly headMatches: boolean | null;
  readonly badge: StoredBadge;
  readonly reason: string;
}

function rebuildPayload(badge: StoredBadge): CertificationPayload {
  const { report } = badge;
  const criteria = signedCriteriaFromResults(report.criteriaResults);
  return {
    kind: "EduSafetyCertification",
    payloadVersion: "1",
    subjectKey: `github:${report.repository.repositoryId}:${report.commitSha}`,
    repositoryId: report.repository.repositoryId,
    canonicalRepositoryUrl: report.repository.canonicalRepositoryUrl,
    commitSha: report.commitSha,
    reportHash: badge.reportHash,
    decision: "PASS",
    certificationPolicyId: report.policy.policyId,
    policyHash: report.policy.policyHash,
    policyVersion: report.policy.policyVersion,
    criteriaHash: badge.criteriaHash,
    criteria,
    rulesetVersion: report.policy.rulesetVersion,
  };
}

// 공개 검증·SVG 요청은 로그인 없이 누구나 반복할 수 있고, 요청마다 GitHub API 를 두 번 부른다.
// 캐시가 없으면 README 에 붙은 인증마크 조회나 단순 반복 요청만으로 서버의 GitHub 한도가 바닥나
// 모든 인증이 UNVERIFIED 로 보이고 새 발급도 막힌다. 저장소별 HEAD 를 짧게 기억해 호출을 묶는다.
export const HEAD_CACHE_TTL_MS = 60_000;
export const HEAD_FAILURE_CACHE_TTL_MS = 10_000;
const HEAD_CACHE_MAX_ENTRIES = 1_024;

interface HeadCacheEntry {
  readonly lookup: Promise<string | null>;
  expiresAt: number;
}

export interface VerifyOptions {
  /** 기억해 둔 HEAD 를 쓰지 않고 지금 다시 확인한다 (방금 발급한 인증의 첫 응답용). */
  readonly freshHead?: boolean;
}

export class BadgeVerificationService {
  readonly #headCache = new Map<number, HeadCacheEntry>();

  public constructor(
    private readonly repository: CertificationRepository,
    private readonly sourceProvider: RepositorySourceProvider,
    private readonly config: Pick<AppConfig, "eas">,
    private readonly now: () => Date = () => new Date(),
  ) {}

  public async getAndVerify(uid: string): Promise<VerificationResult | null> {
    const badge = await this.repository.getBadge(uid);
    if (!badge) return null;
    return this.verify(badge);
  }

  #currentHead(repository: RepositorySnapshot, fresh: boolean): Promise<string | null> {
    const nowMs = this.now().getTime();
    const cached = this.#headCache.get(repository.repositoryId);
    if (!fresh && cached !== undefined && cached.expiresAt > nowMs) return cached.lookup;

    this.#headCache.delete(repository.repositoryId);
    while (this.#headCache.size >= HEAD_CACHE_MAX_ENTRIES) {
      const oldest = this.#headCache.keys().next();
      if (oldest.done) break;
      this.#headCache.delete(oldest.value);
    }
    const entry: HeadCacheEntry = {
      // 진행 중인 조회도 함께 쓴다 — 같은 저장소에 동시에 온 요청이 GitHub 를 한 번만 부른다.
      lookup: this.sourceProvider.getDefaultBranchHead(repository).then(
        (head) => {
          // 확인 실패는 더 짧게 기억한다 (일시 장애가 풀리면 곧 다시 확인).
          if (head === null) entry.expiresAt = Math.min(entry.expiresAt, nowMs + HEAD_FAILURE_CACHE_TTL_MS);
          return head;
        },
        (error: unknown) => {
          if (this.#headCache.get(repository.repositoryId) === entry) {
            this.#headCache.delete(repository.repositoryId);
          }
          throw error;
        },
      ),
      expiresAt: nowMs + HEAD_CACHE_TTL_MS,
    };
    this.#headCache.set(repository.repositoryId, entry);
    return entry.lookup;
  }

  public async verify(badge: StoredBadge, options: VerifyOptions = {}): Promise<VerificationResult> {
    const invalid = (reason: string): VerificationResult => ({
      status: "INVALID",
      integrityValid: false,
      currentHead: null,
      headMatches: null,
      badge,
      reason,
    });
    try {
      if (
        canonicalHash(badge.report) !== badge.reportHash ||
        canonicalJson(badge.policySnapshot) !== canonicalJson(badge.report.policy) ||
        calculatePolicyHash({
          policyId: badge.policySnapshot.policyId,
          name: badge.policySnapshot.name,
          policyVersion: badge.policySnapshot.policyVersion,
          rulesetVersion: badge.policySnapshot.rulesetVersion,
          criteria: badge.policySnapshot.criteria,
          safetyBlockers: badge.policySnapshot.safetyBlockers,
        }) !== badge.policySnapshot.policyHash ||
        badge.report.criteriaResults.length !== badge.report.policy.criteria.length ||
        badge.report.criteriaResults.some((result) => result.result !== "PASS") ||
        badge.report.safetyBlockers.some((blocker) => blocker.triggered)
      ) {
        return invalid("검사 또는 정책 snapshot이 일치하지 않습니다.");
      }
      const signedCriteria = signedCriteriaFromResults(badge.report.criteriaResults);
      if (calculateCriteriaHash(signedCriteria) !== badge.criteriaHash) {
        return invalid("심사 항목 hash가 일치하지 않습니다.");
      }
      const rebuiltPayload = rebuildPayload(badge);
      const rebuiltCanonicalPayload = canonicalJson(rebuiltPayload);
      if (
        canonicalJson(badge.proof.payload) !== rebuiltCanonicalPayload ||
        badge.proof.canonicalPayload !== rebuiltCanonicalPayload ||
        badge.proof.payload.policyHash !== badge.report.policy.policyHash ||
        badge.proof.payload.reportHash !== badge.reportHash ||
        badge.proof.payload.criteriaHash !== badge.criteriaHash
      ) {
        return invalid("서명 statement와 DB snapshot이 일치하지 않습니다.");
      }
      const expectedTypedDataSnapshot = {
        domain: badge.proof.domain,
        types: badge.proof.types,
        primaryType: badge.proof.primaryType,
        message: badge.proof.message,
      };
      if (canonicalJson(badge.typedDataSnapshot) !== canonicalJson(expectedTypedDataSnapshot)) {
        return invalid("저장된 typed data snapshot이 일치하지 않습니다.");
      }
      const signature = verifyAttestationSignature(badge.proof, this.config, rebuiltCanonicalPayload);
      if (!signature.valid) return invalid(signature.reason);

      const issuedAtSeconds = Math.floor(new Date(badge.proof.issuedAt).getTime() / 1000);
      const expirationSeconds = BigInt(badge.proof.message.expirationTime);
      if (
        !Number.isFinite(issuedAtSeconds) ||
        String(issuedAtSeconds) !== badge.proof.message.time ||
        (expirationSeconds === 0n
          ? badge.proof.expiresAt !== null
          : badge.proof.expiresAt !== new Date(Number(expirationSeconds) * 1000).toISOString())
      ) {
        return invalid("발급 또는 만료 snapshot이 일치하지 않습니다.");
      }
    } catch {
      return invalid("인증 proof를 재구성할 수 없습니다.");
    }

    if (badge.revokedAt !== null) {
      return {
        status: "REVOKED",
        integrityValid: true,
        currentHead: null,
        headMatches: null,
        badge,
        reason: "운영 DB에서 취소된 인증입니다.",
      };
    }
    if (badge.proof.expiresAt !== null && this.now().getTime() >= new Date(badge.proof.expiresAt).getTime()) {
      return {
        status: "EXPIRED",
        integrityValid: true,
        currentHead: null,
        headMatches: null,
        badge,
        reason: "인증 유효기간이 지났습니다.",
      };
    }
    const currentHead = await this.#currentHead(badge.report.repository, options.freshHead === true);
    if (currentHead === null) {
      return {
        status: "UNVERIFIED",
        integrityValid: true,
        currentHead: null,
        headMatches: null,
        badge,
        reason: "현재 저장소 HEAD를 일시적으로 확인할 수 없습니다.",
      };
    }
    if (currentHead !== badge.report.commitSha) {
      return {
        status: "STALE",
        integrityValid: true,
        currentHead,
        headMatches: false,
        badge,
        reason: "현재 저장소 HEAD가 인증받은 exact commit과 다릅니다.",
      };
    }
    return {
      status: "VALID",
      integrityValid: true,
      currentHead,
      headMatches: true,
      badge,
      reason: "서명과 저장된 검사 snapshot이 모두 일치합니다.",
    };
  }
}
