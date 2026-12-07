import { createHash } from "node:crypto";
import { lstat, readdir, readFile } from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";
import { brotliCompress, constants as zlibConstants, gzip } from "node:zlib";
import type { RequestHandler } from "express";

// 빌드가 만든 화면 스크립트·스타일(client-dist/assets)을 압축해 보내는 처리기.
//
// - 대상은 서버가 시작한 뒤 처음 읽은 디렉터리 목록에 있는 파일뿐이다. 요청 경로를 파일 경로로 바꾸지 않고
//   목록의 이름과 정확히 같은지만 본다 — 경로 표기(%2e, //, ..)로 다른 파일을 꺼낼 수 없다.
// - 응답 전체에 압축 미들웨어를 거는 대신 정적 파일만 압축한다. API 응답은 요청 값과 세션 정보를 함께 담을 수
//   있어, 압축 길이로 내용을 추측하는 공격(BREACH)의 조건이 된다.
// - 파일 이름에 내용 해시가 들어 있으므로(예: index-91gSrVWJ.js) 내용이 바뀌면 이름도 바뀐다. 운영에서는
//   1년 캐시 + immutable 로 보내 재방문 때 요청 자체가 없게 한다.

const brotliCompressAsync = promisify(brotliCompress);
const gzipAsync = promisify(gzip);

const CONTENT_TYPES: Readonly<Record<string, string>> = {
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".map": "application/json; charset=utf-8",
};

// 이보다 큰 파일은 메모리에 올리지 않고 express.static 에 맡긴다.
export const MAX_COMPRESSED_ASSET_BYTES = 4 * 1024 * 1024;
// 이보다 작으면 압축해도 줄어드는 것이 없다.
const MIN_COMPRESSIBLE_BYTES = 1024;

type Encoding = "br" | "gzip" | "identity";

interface EncodedBody {
  readonly encoding: Encoding;
  readonly payload: Buffer;
  readonly etag: string;
}

interface AssetEntry {
  readonly filePath: string;
  readonly contentType: string;
  readonly bodies: Map<Encoding, Promise<EncodedBody>>;
}

export interface HashedAssetOptions {
  /** true 면 1년 캐시 + immutable. 개발 중에는 false 로 두어 매번 다시 확인하게 한다. */
  readonly immutable: boolean;
}

/** `Accept-Encoding` 에서 서버가 쓸 인코딩을 고른다 (q=0 은 거절로 본다). */
export function negotiateEncoding(header: string | undefined): Encoding {
  if (header === undefined || header.length > 1024) return "identity";
  const accepted = new Set<string>();
  for (const part of header.split(",")) {
    const [name = "", ...parameters] = part.trim().toLowerCase().split(";");
    const quality = parameters.map((parameter) => parameter.trim()).find((parameter) => parameter.startsWith("q="));
    if (quality !== undefined && !(Number.parseFloat(quality.slice(2)) > 0)) continue;
    accepted.add(name.trim());
  }
  if (accepted.has("br")) return "br";
  if (accepted.has("gzip")) return "gzip";
  return "identity";
}

async function listAssets(directory: string): Promise<Map<string, AssetEntry>> {
  const assets = new Map<string, AssetEntry>();
  let names: string[];
  try {
    names = await readdir(directory);
  } catch {
    return assets; // 화면을 빌드하지 않은 서버 — 처리할 파일이 없다.
  }
  for (const name of names) {
    const contentType = CONTENT_TYPES[path.extname(name).toLowerCase()];
    if (contentType === undefined) continue;
    const filePath = path.join(directory, name);
    // lstat: 심볼릭 링크는 따라가지 않는다 — 디렉터리 밖 파일을 가리킬 수 있다.
    const info = await lstat(filePath).catch(() => null);
    if (info === null || !info.isFile() || info.size > MAX_COMPRESSED_ASSET_BYTES) continue;
    assets.set(name, { filePath, contentType, bodies: new Map() });
  }
  return assets;
}

async function compress(source: Buffer, encoding: Encoding): Promise<Buffer> {
  if (encoding === "identity" || source.length < MIN_COMPRESSIBLE_BYTES) return source;
  if (encoding === "gzip") return gzipAsync(source, { level: 9 });
  return brotliCompressAsync(source, {
    params: {
      [zlibConstants.BROTLI_PARAM_MODE]: zlibConstants.BROTLI_MODE_TEXT,
      [zlibConstants.BROTLI_PARAM_QUALITY]: zlibConstants.BROTLI_MAX_QUALITY,
      [zlibConstants.BROTLI_PARAM_SIZE_HINT]: source.length,
    },
  });
}

async function encodeAsset(filePath: string, requested: Encoding): Promise<EncodedBody> {
  const source = await readFile(filePath);
  const compressed = await compress(source, requested);
  // 압축해도 줄지 않으면(아주 작은 파일) 원본을 보낸다 — 그때는 Content-Encoding 을 붙이지 않는다.
  const encoding: Encoding = compressed.length < source.length ? requested : "identity";
  const payload = encoding === "identity" ? source : compressed;
  const etag = `"${createHash("sha256").update(payload).digest("base64url").slice(0, 27)}"`;
  return { encoding, payload, etag };
}

function bodyFor(entry: AssetEntry, requested: Encoding): Promise<EncodedBody> {
  let body = entry.bodies.get(requested);
  if (body === undefined) {
    // 같은 파일을 동시에 요청해도 읽기·압축은 한 번만 한다. 실패는 기억하지 않는다.
    body = encodeAsset(entry.filePath, requested);
    entry.bodies.set(requested, body);
    body.catch(() => entry.bodies.delete(requested));
  }
  return body;
}

export function createHashedAssetHandler(directory: string, options: HashedAssetOptions): RequestHandler {
  let listing: Promise<Map<string, AssetEntry>> | undefined;
  const cacheControl = options.immutable ? "public, max-age=31536000, immutable" : "no-cache";

  return (request, response, next) => {
    if (request.method !== "GET" && request.method !== "HEAD") {
      next();
      return;
    }
    listing ??= listAssets(directory);
    void listing
      .then(async (assets) => {
        // 라우터가 넘겨준 경로("/이름")를 풀지 않고 그대로 목록과 대조한다.
        const entry = assets.get(request.path.slice(1));
        if (entry === undefined) {
          next();
          return;
        }
        const { encoding, payload, etag } = await bodyFor(entry, negotiateEncoding(request.headers["accept-encoding"]));

        response.setHeader("Vary", "Accept-Encoding");
        response.setHeader("Cache-Control", cacheControl);
        response.setHeader("ETag", etag);
        if (request.headers["if-none-match"] === etag) {
          response.status(304).end();
          return;
        }
        response.setHeader("Content-Type", entry.contentType);
        response.setHeader("Content-Length", String(payload.length));
        if (encoding !== "identity") response.setHeader("Content-Encoding", encoding);
        response.status(200).end(request.method === "HEAD" ? undefined : payload);
      })
      .catch(() => {
        // 읽기·압축 실패 — express.static 이 원본을 그대로 보내게 넘긴다.
        if (!response.headersSent) next();
      });
  };
}
