import http from "node:http";
import type { AddressInfo } from "node:net";
import { createApp } from "../../src/app.js";
import {
  FixtureSourceProvider,
  InMemoryCertificationRepository,
  makeTestConfig,
} from "../helpers/test-fixtures.js";

// supertest 는 경로를 정규화하므로, 손대지 않은 요청 줄을 그대로 보낸다.
function rawGet(port: number, rawPath: string): Promise<{ status: number; location: string | undefined; body: string }> {
  return new Promise((resolve, reject) => {
    const request = http.request({ host: "127.0.0.1", port, method: "GET", path: rawPath }, (response) => {
      const chunks: Buffer[] = [];
      response.on("data", (chunk: Buffer) => chunks.push(chunk));
      response.on("end", () => resolve({
        status: response.statusCode ?? 0,
        location: response.headers.location,
        body: Buffer.concat(chunks).toString("utf8"),
      }));
    });
    request.on("error", reject);
    request.end();
  });
}

describe("admin page gate", () => {
  let server: http.Server;
  let port: number;

  beforeAll(async () => {
    const app = createApp({
      config: await makeTestConfig(),
      repository: new InMemoryCertificationRepository(),
      sourceProvider: new FixtureSourceProvider(),
    });
    server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    port = (server.address() as AddressInfo).port;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it.each([
    "/admin-certification.html",
    "/admin%2Dcertification.html",
    "/%61dmin-certification.html",
    "/admin-certification%2Ehtml",
    "//admin-certification.html",
    "/./admin-certification.html",
    "/x/../admin-certification.html",
    "/x/%2e%2e/admin-certification.html",
    "/ADMIN-CERTIFICATION.HTML",
    "/admin-certification.html/",
  ])("never serves the admin page to an anonymous request for %s", async (rawPath) => {
    const response = await rawGet(port, rawPath);
    expect(response.body).not.toContain("admin-certification.js");
    expect(response.status).not.toBe(200);
  });

  it("still serves public static pages", async () => {
    const response = await rawGet(port, "/admin-login.html");
    expect(response.status).toBe(200);
  });

  it("serves HTML pages revalidated on every visit so a new deploy is picked up immediately", async () => {
    const response = await new Promise<http.IncomingMessage>((resolve, reject) => {
      http.get({ host: "127.0.0.1", port, path: "/admin-login.html" }, resolve).on("error", reject);
    });
    response.resume();
    expect(response.statusCode).toBe(200);
    expect(response.headers["cache-control"]).toBe("no-cache");
    expect(response.headers.etag).toBeTruthy();
  });

  it("falls through to the JSON 404 for a script that is not part of the build", async () => {
    const response = await rawGet(port, "/assets/does-not-exist-12345678.js");
    expect(response.status).toBe(404);
    expect(response.body).toContain("NOT_FOUND");
  });
});
