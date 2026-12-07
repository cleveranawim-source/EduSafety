import { mkdtemp, mkdir, rm, symlink, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import express from "express";
import request from "supertest";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createHashedAssetHandler, negotiateEncoding } from "../../src/http/static-assets.js";

const SCRIPT = `export const message = ${JSON.stringify("화면 스크립트 ".repeat(400))};\n`;
const TINY = "a{}";

let root: string;

function makeApp(immutable: boolean) {
  const app = express();
  app.use("/assets", createHashedAssetHandler(path.join(root, "assets"), { immutable }));
  app.use((_request, response) => response.status(404).send("fallthrough"));
  return app;
}

// 본문을 문자열로 바꾸지 않고 바이트로 받는다. supertest 가 Content-Encoding 을 보고 압축을 풀어 주므로,
// 풀린 본문이 원본과 같으면 서버가 보낸 압축 본문이 올바른 것이다 (보낸 크기는 Content-Length 로 본다).
const raw = (app: express.Express, url: string, encoding: string) =>
  request(app)
    .get(url)
    .set("Accept-Encoding", encoding)
    .buffer(true)
    .parse((response, callback) => {
      const chunks: Buffer[] = [];
      response.on("data", (chunk: Buffer) => chunks.push(chunk));
      response.on("end", () => callback(null, Buffer.concat(chunks)));
    });

beforeAll(async () => {
  root = await mkdtemp(path.join(os.tmpdir(), "edusafety-assets-"));
  await mkdir(path.join(root, "assets", "nested"), { recursive: true });
  await writeFile(path.join(root, "assets", "index-AbC123.js"), SCRIPT);
  await writeFile(path.join(root, "assets", "tiny-Zz9.css"), TINY);
  await writeFile(path.join(root, "assets", "notes.txt"), "not served by this handler");
  await writeFile(path.join(root, "assets", "nested", "inner.js"), "nested");
  await writeFile(path.join(root, "secret.js"), "outside the assets directory");
  await symlink(path.join(root, "secret.js"), path.join(root, "assets", "link.js")).catch(() => undefined);
});

afterAll(async () => {
  await rm(root, { recursive: true, force: true });
});

describe("hashed asset handler", () => {
  it("serves brotli when the browser accepts it and the body round-trips", async () => {
    const response = await raw(makeApp(true), "/assets/index-AbC123.js", "gzip, deflate, br").expect(200);
    expect(response.headers["content-encoding"]).toBe("br");
    expect(response.headers["content-type"]).toBe("text/javascript; charset=utf-8");
    expect(response.headers.vary).toContain("Accept-Encoding");
    expect(Number(response.headers["content-length"])).toBeLessThan(Buffer.byteLength(SCRIPT) / 5);
    expect((response.body as Buffer).toString("utf8")).toBe(SCRIPT);
  });

  it("falls back to gzip, then to the original bytes", async () => {
    const gzipped = await raw(makeApp(true), "/assets/index-AbC123.js", "gzip").expect(200);
    expect(gzipped.headers["content-encoding"]).toBe("gzip");
    expect(Number(gzipped.headers["content-length"])).toBeLessThan(Buffer.byteLength(SCRIPT) / 5);
    expect((gzipped.body as Buffer).toString("utf8")).toBe(SCRIPT);

    const plain = await raw(makeApp(true), "/assets/index-AbC123.js", "identity").expect(200);
    expect(plain.headers["content-encoding"]).toBeUndefined();
    expect(Number(plain.headers["content-length"])).toBe(Buffer.byteLength(SCRIPT));
    expect((plain.body as Buffer).toString("utf8")).toBe(SCRIPT);
  });

  it("does not label a file as compressed when compression would not shrink it", async () => {
    const response = await raw(makeApp(true), "/assets/tiny-Zz9.css", "br, gzip").expect(200);
    expect(response.headers["content-encoding"]).toBeUndefined();
    expect((response.body as Buffer).toString("utf8")).toBe(TINY);
    expect(response.headers["content-type"]).toBe("text/css; charset=utf-8");
  });

  it("marks hashed files immutable in production and revalidated otherwise", async () => {
    await request(makeApp(true))
      .get("/assets/index-AbC123.js")
      .expect("Cache-Control", "public, max-age=31536000, immutable");
    await request(makeApp(false)).get("/assets/index-AbC123.js").expect("Cache-Control", "no-cache");
  });

  it("answers 304 for a matching ETag and keeps ETags distinct per encoding", async () => {
    const app = makeApp(false);
    const br = await raw(app, "/assets/index-AbC123.js", "br").expect(200);
    const gz = await raw(app, "/assets/index-AbC123.js", "gzip").expect(200);
    expect(br.headers.etag).toMatch(/^"[\w-]{27}"$/);
    expect(br.headers.etag).not.toBe(gz.headers.etag);
    await request(app)
      .get("/assets/index-AbC123.js")
      .set("Accept-Encoding", "br")
      .set("If-None-Match", br.headers.etag as string)
      .expect(304)
      .expect(({ text }) => expect(text).toBe(""));
  });

  it("answers HEAD with headers only", async () => {
    const response = await request(makeApp(true)).head("/assets/index-AbC123.js").set("Accept-Encoding", "br").expect(200);
    expect(response.headers["content-encoding"]).toBe("br");
    expect(Number(response.headers["content-length"])).toBeGreaterThan(0);
  });

  it.each([
    "/assets/../secret.js",
    "/assets/%2e%2e/secret.js",
    "/assets/..%2fsecret.js",
    "/assets/%2e%2e%2fsecret.js",
    "/assets//index-AbC123.js",
    "/assets/nested/inner.js",
    "/assets/nested%2finner.js",
    "/assets/index-AbC123.js%00",
    "/assets/index%2dAbC123.js",
    "/assets/notes.txt",
    "/assets/link.js",
    "/assets/missing.js",
    "/assets/",
  ])("passes anything that is not an exact listed file name to the next handler: %s", async (url) => {
    const response = await raw(makeApp(true), url, "br");
    expect(response.status).toBe(404);
    expect((response.body as Buffer).toString("utf8")).not.toContain("outside the assets directory");
  });

  it("does not handle writes", async () => {
    await request(makeApp(true)).post("/assets/index-AbC123.js").expect(404);
  });

  it("compresses once for concurrent requests", async () => {
    const app = makeApp(true);
    const responses = await Promise.all(
      Array.from({ length: 12 }, () => raw(app, "/assets/index-AbC123.js", "br").expect(200)),
    );
    expect(new Set(responses.map((response) => response.headers.etag as string)).size).toBe(1);
  });

  it("passes through when the build output is missing", async () => {
    const app = express();
    app.use("/assets", createHashedAssetHandler(path.join(root, "does-not-exist"), { immutable: true }));
    app.use((_request, response) => response.status(404).send("fallthrough"));
    await request(app).get("/assets/index-AbC123.js").expect(404, "fallthrough");
  });
});

describe("Accept-Encoding negotiation", () => {
  it.each([
    ["br", "br"],
    ["gzip, deflate, br", "br"],
    ["gzip, deflate", "gzip"],
    ["GZIP", "gzip"],
    ["br;q=0, gzip", "gzip"],
    ["br;q=0, gzip;q=0", "identity"],
    ["br; q=0.0 , gzip ; q=0.5", "gzip"],
    ["deflate", "identity"],
    ["", "identity"],
    ["*", "identity"],
  ] as const)("%j → %s", (header, expected) => {
    expect(negotiateEncoding(header)).toBe(expected);
  });

  it("treats a missing or oversized header as no compression", () => {
    expect(negotiateEncoding(undefined)).toBe("identity");
    expect(negotiateEncoding(`${"x, ".repeat(600)}br`)).toBe("identity");
  });
});
