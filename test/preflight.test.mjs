import test from "node:test";
import assert from "node:assert/strict";
import { runPreflight } from "../scripts/preflight-check.mjs";

async function runWithCapturedOutput(fn) {
  const logs = [];
  const originalLog = console.log;
  const originalWarn = console.warn;
  const originalError = console.error;
  console.log = (...args) => logs.push(args.join(" "));
  console.warn = (...args) => logs.push(args.join(" "));
  console.error = (...args) => logs.push(args.join(" "));
  try {
    const result = await fn();
    return {
      result,
      logs,
      text: `${JSON.stringify(result, null, 2)}\n${logs.join("\n")}`,
    };
  } finally {
    console.log = originalLog;
    console.warn = originalWarn;
    console.error = originalError;
  }
}

function isPass(result) {
  if (typeof result?.ok === "boolean") return result.ok;
  if (typeof result?.exitCode === "number") return result.exitCode === 0;
  return false;
}

test("preflight: 302 to *.cloudflareaccess.com fails with Architecture 1 + Workers & Pages -> Access guidance and team domain", async () => {
  const mockFetch = async () =>
    new Response("", {
      status: 302,
      headers: {
        Location:
          "https://lingering-meadow-4096.cloudflareaccess.com/cdn-cgi/access/login/api.example.com",
      },
    });

  const { result, text } = await runWithCapturedOutput(() =>
    runPreflight({
      workerUrl: "https://worker.example.com",
      fetch: mockFetch,
    })
  );

  assert.equal(isPass(result), false);
  assert.match(text, /lingering-meadow-4096\.cloudflareaccess\.com/i);
  assert.match(text, /Architecture 1/i);
  assert.match(text, /Workers\s*&\s*Pages.*Access/is);
});

test("preflight: 403 with cf-mitigated: challenge fails with WAF/Bot Fight Mode message", async () => {
  const mockFetch = async () =>
    new Response("Attention Required! | Cloudflare", {
      status: 403,
      headers: {
        "cf-mitigated": "challenge",
      },
    });

  const { result, text } = await runWithCapturedOutput(() =>
    runPreflight({
      workerUrl: "https://worker.example.com",
      fetch: mockFetch,
    })
  );

  assert.equal(isPass(result), false);
  assert.match(text, /WAF|Bot Fight Mode/i);
});

test("preflight: 401/403 without cf-mitigated flags strict service token / Access policy warning", async () => {
  for (const status of [401, 403]) {
    const mockFetch = async () =>
      new Response(status === 401 ? "Unauthorized" : "Forbidden", {
        status,
      });

    const { result, text } = await runWithCapturedOutput(() =>
      runPreflight({
        workerUrl: "https://worker.example.com",
        fetch: mockFetch,
      })
    );

    assert.equal(isPass(result), false, `Expected failure for status ${status}`);
    assert.match(text, /service token|Access policy/i);
  }
});

test("preflight: 200 on Worker with zero X-Oubliette-* headers passes (ok: true / exitCode 0)", async () => {
  const mockFetch = async () =>
    new Response(JSON.stringify({ status: "ok", items: [] }), {
      status: 200,
      headers: {
        "Content-Type": "application/json",
        "Cache-Control": "no-store",
      },
    });

  const { result } = await runWithCapturedOutput(() =>
    runPreflight({
      workerUrl: "https://worker.example.com",
      fetch: mockFetch,
    })
  );

  assert.equal(isPass(result), true);
  if (typeof result?.exitCode === "number") {
    assert.equal(result.exitCode, 0);
  }
  if (typeof result?.ok === "boolean") {
    assert.equal(result.ok, true);
  }
});

test("preflight: 200 on Worker with leaked X-Oubliette-Layer fails", async () => {
  const mockFetch = async () =>
    new Response(JSON.stringify({ status: "ok" }), {
      status: 200,
      headers: {
        "Content-Type": "application/json",
        "X-Oubliette-Layer": "Layer-0-Production",
      },
    });

  const { result, text } = await runWithCapturedOutput(() =>
    runPreflight({
      workerUrl: "https://worker.example.com",
      fetch: mockFetch,
    })
  );

  assert.equal(isPass(result), false);
  assert.match(text, /X-Oubliette-Layer|X-Oubliette-/i);
});

test("preflight: --origin-url returning 302 (*.cloudflareaccess.com) or 401/403 passes Origin Lock Check; returning 200 emits warning", async () => {
  const workerOkResponse = () =>
    new Response(JSON.stringify({ status: "ok" }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });

  // 1. Origin returning 302 to *.cloudflareaccess.com -> passes
  {
    const mockFetch = async (input) => {
      const url = typeof input === "string" ? input : input.url;
      if (url.startsWith("https://origin.example.com")) {
        return new Response("", {
          status: 302,
          headers: {
            Location: "https://lingering-meadow-4096.cloudflareaccess.com/cdn-cgi/access/login/origin",
          },
        });
      }
      return workerOkResponse();
    };

    const { result } = await runWithCapturedOutput(() =>
      runPreflight({
        workerUrl: "https://worker.example.com",
        originUrl: "https://origin.example.com",
        fetch: mockFetch,
      })
    );
    assert.equal(isPass(result), true);
  }

  // 2. Origin returning 401 or 403 -> passes Origin Lock Check
  for (const status of [401, 403]) {
    const mockFetch = async (input) => {
      const url = typeof input === "string" ? input : input.url;
      if (url.startsWith("https://origin.example.com")) {
        return new Response("Access denied", { status });
      }
      return workerOkResponse();
    };

    const { result } = await runWithCapturedOutput(() =>
      runPreflight({
        workerUrl: "https://worker.example.com",
        originUrl: "https://origin.example.com",
        fetch: mockFetch,
      })
    );
    assert.equal(isPass(result), true, `Expected Origin Lock Check pass for ${status}`);
  }

  // 3. Origin returning 200 -> emits warning (origin publicly reachable without Access)
  {
    const mockFetch = async (input) => {
      const url = typeof input === "string" ? input : input.url;
      if (url.startsWith("https://origin.example.com")) {
        return new Response(JSON.stringify({ public: true }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return workerOkResponse();
    };

    const { text } = await runWithCapturedOutput(() =>
      runPreflight({
        workerUrl: "https://worker.example.com",
        originUrl: "https://origin.example.com",
        fetch: mockFetch,
      })
    );
    assert.match(text, /warn|public|200|unprotected|origin/i);
  }
});

test("preflight: --token returning 302 to *.cloudflareaccess.com fails with Service Token policy guidance", async () => {
  const mockFetch = async (_input, init) => {
    const headers = new Headers(init?.headers || {});
    if (headers.get("Authorization")) {
      return new Response("", {
        status: 302,
        headers: {
          Location:
            "https://lingering-meadow-4096.cloudflareaccess.com/cdn-cgi/access/login/api.example.com",
        },
      });
    }
    return new Response(JSON.stringify({ status: "ok" }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  };

  const { result, text } = await runWithCapturedOutput(() =>
    runPreflight({
      workerUrl: "https://worker.example.com",
      token: "tok_live_test_123",
      fetch: mockFetch,
    })
  );

  assert.equal(isPass(result), false);
  assert.match(text, /Service Token|service token/i);
});
