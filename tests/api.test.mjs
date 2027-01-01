import { describe, expect, it, vi } from "vitest";
import {
  PaymosApiError,
  PaymosClient,
  PaymosConfigurationError,
  PaymosError,
  RedirectRefusedError,
  fetchServerTime,
  isAllowedApiOrigin,
  isSafeHttpsUrl,
  isSafePaymosCheckoutUrl,
  normalizeApiBaseUrl,
} from "../extension/lib/api.js";
import { redactSecrets } from "../extension/lib/crypto.js";

function jsonResponse(body, status = 200, headers = {}) {
  const text = typeof body === "string" ? body : JSON.stringify(body);
  return new Response(text, {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

describe("Strict single-origin HTTPS allowlist and URL security", () => {
  it("allows ONLY https://api.paymos.io", () => {
    expect(isAllowedApiOrigin("https://api.paymos.io")).toBe(true);
    expect(isAllowedApiOrigin("https://api.paymos.io/")).toBe(true);
    expect(isAllowedApiOrigin("https://API.PAYMOS.IO/")).toBe(true);
    expect(normalizeApiBaseUrl()).toBe("https://api.paymos.io");
    expect(normalizeApiBaseUrl("https://api.paymos.io/")).toBe("https://api.paymos.io");
  });

  it("rejects non-HTTPS, custom origins, embedded credentials, ports, paths, and SSRF targets", () => {
    const rejected = [
      "http://api.paymos.io",
      "https://evil.example",
      "https://api.paymos.io.evil.com",
      "https://evilapi.paymos.io",
      "https://paymos.io",
      "https://app.paymos.io",
      "https://user:pass@api.paymos.io",
      "https://api.paymos.io:443",
      "https://api.paymos.io:8443",
      "https://api.paymos.io/v1",
      "https://api.paymos.io?foo=bar",
      "https://api.paymos.io#frag",
      "https://localhost",
      "https://127.0.0.1",
      "https://169.254.169.254",
      "https://[::1]",
      "javascript:alert(1)",
      "file:///etc/passwd",
    ];
    for (const candidate of rejected) {
      expect(isAllowedApiOrigin(candidate), `should reject ${candidate}`).toBe(false);
      expect(() => normalizeApiBaseUrl(candidate)).toThrow(PaymosConfigurationError);
    }
  });

  it("validates external https:// links and canonical Paymos checkout URLs safely", () => {
    expect(isSafeHttpsUrl("https://paymos.io/privacy")).toBe(true);
    expect(isSafeHttpsUrl("http://paymos.io/privacy")).toBe(false);
    expect(isSafeHttpsUrl("javascript:alert(1)")).toBe(false);
    expect(isSafeHttpsUrl("data:text/html,<h1>x</h1>")).toBe(false);
    expect(isSafeHttpsUrl("https://user:pass@paymos.io")).toBe(false);
    expect(isSafeHttpsUrl("https://@paymos.io/privacy")).toBe(false);

    expect(isSafePaymosCheckoutUrl("https://checkout.paymos.io/invoice/inv_123")).toBe(true);
    expect(isSafePaymosCheckoutUrl("https://pay.paymos.io/i/inv_123")).toBe(true);
    expect(isSafePaymosCheckoutUrl("https://@checkout.paymos.io/invoice/inv_123")).toBe(false);
    expect(isSafePaymosCheckoutUrl("https://:@checkout.paymos.io/invoice/inv_123")).toBe(false);
    expect(isSafePaymosCheckoutUrl("https://checkout.paymos.io:443/invoice/inv_123")).toBe(false);
    expect(isSafePaymosCheckoutUrl("https://checkout.paymos.io:8443/invoice/inv_123")).toBe(false);
    expect(isSafePaymosCheckoutUrl("https://paymos.io.evil.com/invoice/inv_123")).toBe(false);
    expect(isSafePaymosCheckoutUrl("https://.paymos.io/invoice/inv_123")).toBe(false);
    expect(isSafePaymosCheckoutUrl("https://a..paymos.io/invoice/inv_123")).toBe(false);
    expect(isSafePaymosCheckoutUrl("http://checkout.paymos.io/invoice/inv_123")).toBe(false);
    expect(isSafePaymosCheckoutUrl("javascript:alert(1)")).toBe(false);
  });
});

describe("PaymosClient endpoints, key isolation, retries, redirect refusal, and strict secret redaction", () => {
  it("executes GET /v1/time with redirect: 'manual' and measures clock skew", async () => {
    const mockFetch = vi.fn(async (url, init) => {
      expect(url).toBe("https://api.paymos.io/v1/time");
      expect(init.redirect).toBe("manual");
      expect(init.credentials).toBe("omit");
      expect(init.cache).toBe("no-store");
      expect(init.headers["User-Agent"]).toMatch(/^paymos-edge\/\d+\.\d+\.\d+$/);
      return jsonResponse({ server_time: 1700000000 });
    });

    const timeRes = await fetchServerTime({
      fetch: mockFetch,
      clock: () => 1700000005 * 1000,
    });
    expect(timeRes).toEqual({
      origin: "https://api.paymos.io",
      serverTime: 1700000000,
      localTime: 1700000005,
      skewSeconds: 5,
    });
  });

  it("refuses 302 and opaqueredirect with ZERO retries", async () => {
    const redirect302Fetch = vi.fn(
      async () => new Response(null, { status: 302, headers: { location: "https://evil.example" } }),
    );
    const client302 = new PaymosClient({
      apiKey: "pk_test_k",
      apiSecret: "sk_test_s",
      maxRetries: 3,
      baseDelayMs: 0,
      fetch: redirect302Fetch,
    });
    await expect(client302.getInvoice("inv_100")).rejects.toThrow(RedirectRefusedError);
    expect(redirect302Fetch).toHaveBeenCalledTimes(1);

    const opaqueRedirectFetch = vi.fn(async () => ({
      type: "opaqueredirect",
      status: 0,
      ok: false,
      headers: new Headers(),
      body: { cancel: vi.fn(async () => undefined) },
    }));
    const clientOpaque = new PaymosClient({
      apiKey: "pk_test_k",
      apiSecret: "sk_test_s",
      maxRetries: 3,
      baseDelayMs: 0,
      fetch: opaqueRedirectFetch,
    });
    await expect(clientOpaque.getInvoice("inv_100")).rejects.toThrow(RedirectRefusedError);
    expect(opaqueRedirectFetch).toHaveBeenCalledTimes(1);
  });

  it("enforces strict Payment (pk_*) vs Payout (rk_*) key isolation locally before any fetch()", async () => {
    const mockFetch = vi.fn();

    const paymentClient = new PaymosClient({
      apiKey: "pk_test_pay123",
      apiSecret: "sk_test_paysec123",
      fetch: mockFetch,
    });
    await expect(paymentClient.getBalances()).rejects.toThrow(PaymosConfigurationError);

    const payoutClient = new PaymosClient({
      apiKey: "rk_test_out123",
      apiSecret: "sk_test_outsec123",
      fetch: mockFetch,
    });
    await expect(
      payoutClient.createInvoice({
        projectId: "prj_1",
        amount: "10.00",
        currency: "USD",
        externalOrderId: "o1",
      }),
    ).rejects.toThrow(PaymosConfigurationError);
    await expect(payoutClient.getInvoice("inv_1")).rejects.toThrow(PaymosConfigurationError);
    await expect(payoutClient.listInvoices()).rejects.toThrow(PaymosConfigurationError);
    await expect(payoutClient.cancelInvoice("inv_1")).rejects.toThrow(PaymosConfigurationError);
    await expect(payoutClient.simulatePayment("inv_1", "paid")).rejects.toThrow(
      PaymosConfigurationError,
    );

    const livePaymentClient = new PaymosClient({
      apiKey: "pk_live_real123",
      apiSecret: "sk_live_realsecret123",
      fetch: mockFetch,
    });
    await expect(livePaymentClient.simulatePayment("inv_1", "paid")).rejects.toThrow(
      PaymosConfigurationError,
    );

    expect(mockFetch).not.toHaveBeenCalled();
  });

  it("executes all canonical Merchant API v1 endpoints cleanly on https://api.paymos.io", async () => {
    const calls = [];
    const mockFetch = vi.fn(async (url, init) => {
      calls.push({ url, method: init.method, init });
      if (url === "https://api.paymos.io/v1/invoices" && init.method === "POST") {
        const body = JSON.parse(init.body);
        expect(body.project_id).toBe("prj_1");
        expect(body.amount).toBe("47.00");
        expect(body.currency).toBe("USD");
        expect(body.customer_fee_percent).toBe(50);
        expect(body.products?.[0]).toEqual({
          title: "Studio Pro",
          description: "Monthly plan",
          quantity: 1,
          unit_amount: "47.00",
        });
        return jsonResponse(
          {
            invoice_id: "inv_100",
            project_id: "prj_1",
            status: "awaiting_client",
            is_final: false,
            is_test: true,
            payment_url: "https://checkout.paymos.io/invoice/inv_100",
          },
          201,
        );
      }
      if (url === "https://api.paymos.io/v1/invoices/inv_100" && init.method === "GET") {
        return jsonResponse({
          invoice_id: "inv_100",
          status: "awaiting_client",
          is_test: true,
        });
      }
      if (url.startsWith("https://api.paymos.io/v1/invoices?") && init.method === "GET") {
        expect(url).toBe(
          "https://api.paymos.io/v1/invoices?created_from=1700000000&created_to=1700003600&limit=10&project_id=prj_1&status=paid&status=paid_over",
        );
        return jsonResponse({
          items: [{ invoice_id: "inv_100", status: "paid", amount: "47.00", currency: "USD" }],
          next_cursor: "cur_next_1",
        });
      }
      if (url === "https://api.paymos.io/v1/invoices/inv_100/cancel" && init.method === "POST") {
        expect(JSON.parse(init.body)).toEqual({ reason: "Customer cancelled" });
        return jsonResponse({ invoice_id: "inv_100", status: "cancelled", is_final: true });
      }
      if (
        url === "https://api.paymos.io/v1/sandbox/invoices/inv_100/simulate-payment" &&
        init.method === "POST"
      ) {
        expect(JSON.parse(init.body)).toEqual({ stage: "paid" });
        return jsonResponse({ invoice_id: "inv_100", status: "paid", is_final: true });
      }
      if (url === "https://api.paymos.io/v1/balances" && init.method === "GET") {
        return jsonResponse([
          { currency: "USDT", available: "250.50" },
          { currency: "XAUT", available: "0.15" },
        ]);
      }
      throw new Error(`Unexpected call: ${init.method} ${url}`);
    });

    const sandboxPaymentClient = new PaymosClient({
      apiKey: "pk_test_key123",
      apiSecret: "sk_test_secret123",
      fetch: mockFetch,
      clock: () => 1700000000 * 1000,
    });

    const created = await sandboxPaymentClient.createInvoice({
      projectId: "prj_1",
      amount: "47.00",
      currency: "USD",
      externalOrderId: "order-1",
      title: "Studio Pro",
      description: "Monthly plan",
      customerFeePercent: "50",
    });
    expect(created.invoice_id).toBe("inv_100");
    expect(created.payment_url).toBe("https://checkout.paymos.io/invoice/inv_100");

    const fetched = await sandboxPaymentClient.getInvoice("inv_100");
    expect(fetched.status).toBe("awaiting_client");

    const page = await sandboxPaymentClient.listInvoices({
      projectId: "prj_1",
      status: ["paid_over", "paid"],
      createdFrom: 1700000000,
      createdTo: 1700003600,
      limit: 10,
    });
    expect(page.items).toHaveLength(1);
    expect(page.next_cursor).toBe("cur_next_1");

    const cancelled = await sandboxPaymentClient.cancelInvoice("inv_100", "Customer cancelled");
    expect(cancelled.status).toBe("cancelled");

    const simulated = await sandboxPaymentClient.simulatePayment("inv_100", "paid");
    expect(simulated.status).toBe("paid");

    const payoutClient = new PaymosClient({
      apiKey: "rk_live_payout123",
      apiSecret: "sk_live_payoutsec123",
      fetch: mockFetch,
      clock: () => 1700000000 * 1000,
    });
    const balances = await payoutClient.getBalances();
    expect(balances).toEqual([
      { currency: "USDT", available: "250.50" },
      { currency: "XAUT", available: "0.15" },
    ]);

    for (const c of calls) {
      expect(c.init.redirect).toBe("manual");
      expect(c.init.headers.get("authorization")).toMatch(/^HMAC-SHA256 /);
      expect(c.init.headers.get("user-agent")).toMatch(/^paymos-edge\/\d+\.\d+\.\d+$/);
    }
  });

  it("retries idempotent GET on 503 and POST on 429 with Retry-After, but never retries POST on 500", async () => {
    let getAttempts = 0;
    const sleepCalls = [];
    const retryFetch = vi.fn(async (url, init) => {
      if (init.method === "GET") {
        getAttempts += 1;
        if (getAttempts === 1) {
          return jsonResponse({ status: 503, detail: "Temporary unavailable" }, 503);
        }
        return jsonResponse({ invoice_id: "inv_retry_1", status: "paid" }, 200);
      }
      if (url.endsWith("/cancel")) {
        return jsonResponse({ status: 500, detail: "Server error" }, 500);
      }
      return jsonResponse({ status: 429, detail: "Rate limit" }, 429, { "retry-after": "1" });
    });

    const client = new PaymosClient({
      apiKey: "pk_test_retry",
      apiSecret: "sk_test_retry",
      maxRetries: 1,
      baseDelayMs: 50,
      fetch: retryFetch,
      sleep: async (ms) => {
        sleepCalls.push(ms);
      },
    });

    const inv = await client.getInvoice("inv_retry_1");
    expect(inv.status).toBe("paid");
    expect(getAttempts).toBe(2);
    expect(sleepCalls).toEqual([50]);

    // POST on 500 must NOT retry
    const callsBeforeCancel = retryFetch.mock.calls.length;
    await expect(client.cancelInvoice("inv_retry_1", "test")).rejects.toThrow(PaymosApiError);
    expect(retryFetch.mock.calls.length).toBe(callsBeforeCancel + 1);

    // POST on 429 MUST retry respecting Retry-After
    const callsBeforeCreate = retryFetch.mock.calls.length;
    await expect(
      client.createInvoice({
        projectId: "prj_1",
        amount: "10.00",
        currency: "USD",
        externalOrderId: "o-429",
      }),
    ).rejects.toThrow(PaymosApiError);
    expect(retryFetch.mock.calls.length).toBe(callsBeforeCreate + 2);
    expect(sleepCalls.at(-1)).toBe(1000);
  });

  it("validates customerFeePercent, description-requires-title, mismatched invoice_id, and list date bounds", async () => {
    const capturedBodies = [];
    const mockFetch = vi.fn(async (url, init) => {
      if (init.body) capturedBodies.push(JSON.parse(init.body));
      if (url.endsWith("/cancel")) {
        return jsonResponse({ invoice_id: "inv_wrong", status: "cancelled" });
      }
      if (url.endsWith("/simulate-payment")) {
        return jsonResponse({ invoice_id: "inv_wrong", status: "paid" });
      }
      return jsonResponse({ invoice_id: "inv_ok_1", status: "awaiting_client" }, 201);
    });

    const client = new PaymosClient({
      apiKey: "pk_test_k",
      apiSecret: "sk_test_s",
      fetch: mockFetch,
    });

    await client.createInvoice({
      projectId: "prj_1",
      amount: "10.00",
      currency: "USD",
      externalOrderId: "o-null",
      customerFeePercent: null,
    });
    await client.createInvoice({
      projectId: "prj_1",
      amount: "10.00",
      currency: "USD",
      externalOrderId: "o-blank",
      customerFeePercent: "   ",
    });
    expect("customer_fee_percent" in capturedBodies[0]).toBe(false);
    expect("customer_fee_percent" in capturedBodies[1]).toBe(false);

    for (const badFee of ["1.5", 12.5, -1, 101, "01", "+5", "abc", true]) {
      await expect(
        client.createInvoice({
          projectId: "prj_1",
          amount: "10.00",
          currency: "USD",
          externalOrderId: "o-bad-fee",
          customerFeePercent: badFee,
        }),
      ).rejects.toThrow(PaymosConfigurationError);
    }

    await expect(
      client.createInvoice({
        projectId: "prj_1",
        amount: "10.00",
        currency: "USD",
        externalOrderId: "o-desc-only",
        description: "Orphan description",
      }),
    ).rejects.toThrow(/title is required/i);

    await expect(
      client.createInvoice({
        projectId: "prj_1",
        amount: "100.5",
        currency: "JPY",
        externalOrderId: "ord-1",
      }),
    ).rejects.toThrow(/at most 0 decimal/i);

    await expect(
      client.createInvoice({
        projectId: "prj_1",
        amount: "10.125",
        currency: "USDT",
        externalOrderId: "ord-usdt-3dp",
      }),
    ).rejects.toThrow(/at most 2 decimal/i);

    await expect(
      client.createInvoice({
        projectId: "prj_1",
        amount: "10.00",
        currency: "USD",
        externalOrderId: "wgt_reserved",
      }),
    ).rejects.toThrow(/wgt_/);

    await expect(
      client.createInvoice({
        projectId: "prj_1",
        amount: "0.100000",
        currency: "XAUT",
        network: "SOL",
        externalOrderId: "ord-2",
      }),
    ).rejects.toThrow(/not accepted on deposit network/i);

    await expect(client.cancelInvoice("inv_100", "reason")).rejects.toThrow(/mismatched invoice_id/i);
    await expect(client.simulatePayment("inv_100", "paid")).rejects.toThrow(/mismatched invoice_id/i);

    await expect(
      client.listInvoices({ createdFrom: 1700000000, createdTo: 1700000000 }),
    ).rejects.toThrow(/strictly earlier/i);
    await expect(
      client.listInvoices({ createdFrom: 1700000100, createdTo: 1700000000 }),
    ).rejects.toThrow(/strictly earlier/i);
    await expect(
      client.listInvoices({ createdTo: 253_402_300_800 }),
    ).rejects.toThrow(PaymosConfigurationError);

    // Reject booleans and whitespace-only strings on createdFrom, createdTo, and limit
    for (const badVal of [true, false, "   ", "\t", "10.5", "01"]) {
      await expect(client.listInvoices({ createdFrom: badVal })).rejects.toThrow(
        PaymosConfigurationError,
      );
      await expect(client.listInvoices({ createdTo: badVal })).rejects.toThrow(
        PaymosConfigurationError,
      );
      await expect(client.listInvoices({ limit: badVal })).rejects.toThrow(
        PaymosConfigurationError,
      );
    }

    // Normalize valid raw query and reject malformed raw queries before URL construction / fetch
    const callsBeforeBadQuery = mockFetch.mock.calls.length;
    await expect(client.request("GET", "/v1/invoices", undefined, "?a=1#frag")).rejects.toThrow(
      PaymosConfigurationError,
    );
    await expect(client.request("GET", "/v1/invoices", undefined, "??limit=10")).rejects.toThrow(
      PaymosConfigurationError,
    );
    await expect(client.request("GET", "/v1/invoices", undefined, "?a=1 b=2")).rejects.toThrow(
      PaymosConfigurationError,
    );
    expect(mockFetch.mock.calls.length).toBe(callsBeforeBadQuery);

    const normQueryFetch = vi.fn(async (url) => {
      expect(url).toBe("https://api.paymos.io/v1/invoices?limit=10");
      return jsonResponse({ items: [], next_cursor: null });
    });
    const normQueryClient = new PaymosClient({
      apiKey: "pk_test_k",
      apiSecret: "sk_test_s",
      fetch: normQueryFetch,
    });
    await normQueryClient.request("GET", "/v1/invoices", undefined, "limit=10");
    expect(normQueryFetch).toHaveBeenCalledTimes(1);

    await expect(client.getInvoice("inv_1/../secrets")).rejects.toThrow(PaymosConfigurationError);
    await expect(client.request("GET", "/v1/invoices/../secret")).rejects.toThrow(
      PaymosConfigurationError,
    );
  });

  it("redacts API keys and secrets across 4xx, 5xx, network errors, and RFC 9457 ProblemDetails", async () => {
    const apiKey = "pk_test_VisibleKey991";
    const apiSecret = "sk_test_UltraSecret/Value+99=";

    const fetch400 = vi.fn(async () =>
      jsonResponse(
        {
          type: "about:blank",
          title: "Bad Request",
          status: 400,
          code: "validation_failed",
          detail: `Bad request for ${apiKey} and ${encodeURIComponent(apiSecret)}`,
          errors: [
            {
              code: "invalid",
              field: "amount",
              message: `Echo ${apiSecret}`,
            },
          ],
        },
        400,
        { "x-request-id": `req_${apiSecret}` },
      ),
    );

    const client400 = new PaymosClient({
      apiKey,
      apiSecret,
      maxRetries: 0,
      fetch: fetch400,
    });

    try {
      await client400.getInvoice("inv_1");
      expect.unreachable();
    } catch (err) {
      expect(err).toBeInstanceOf(PaymosApiError);
      expect(err.status).toBe(400);
      expect(err.code).toBe("validation_failed");
      expect(err.problem?.errors?.[0]?.field).toBe("amount");
      const serialized = JSON.stringify(err.toJSON()) + err.message + err.headers.get("x-request-id");
      expect(serialized).not.toContain("VisibleKey991");
      expect(serialized).not.toContain("UltraSecret");
      expect(serialized).toContain("[REDACTED]");
    }

    const fetch500 = vi.fn(async () =>
      jsonResponse(
        { status: 500, detail: `Crash with HMAC-SHA256 ${apiKey}:Sig== ${apiSecret}` },
        500,
      ),
    );
    const client500 = new PaymosClient({
      apiKey,
      apiSecret,
      maxRetries: 0,
      fetch: fetch500,
    });
    try {
      await client500.getInvoice("inv_2");
      expect.unreachable();
    } catch (err) {
      expect(err).toBeInstanceOf(PaymosApiError);
      expect(err.message).not.toContain("UltraSecret");
      expect(err.message).not.toContain("VisibleKey991");
    }

    const fetchNetErr = vi.fn(async () => {
      throw new TypeError(`fetch failed using ${apiSecret} and ${apiKey}`);
    });
    const clientNet = new PaymosClient({
      apiKey,
      apiSecret,
      maxRetries: 0,
      fetch: fetchNetErr,
    });
    try {
      await clientNet.getInvoice("inv_3");
      expect.unreachable();
    } catch (err) {
      expect(err).toBeInstanceOf(PaymosError);
      expect(err.message).not.toContain("UltraSecret");
      expect(err.message).not.toContain("VisibleKey991");
      expect(err.cause?.message).not.toContain("UltraSecret");
    }

    const escaped = `İstanbul \\u0073\\u006b_test_UltraSecret/Value+99= tail`;
    expect(redactSecrets(escaped, [apiSecret])).toBe("İstanbul [REDACTED] tail");
  });
});
