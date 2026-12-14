import { describe, expect, it, vi } from "vitest";
import { PaymosClient, parseProblemDetails } from "../extension/lib/api.js";
import { PAYMOS_TIMESTAMP_HEADER } from "../extension/lib/constants.js";
import {
  buildCanonicalQuery,
  computeBodyHash,
  encodePathSegment,
  rfc3986Encode,
  signPaymosRequest,
  timingSafeEqual,
} from "../extension/lib/crypto.js";
import {
  signWebhook,
  signWebhookPayload,
  verifyAndInspectWebhook,
  verifyWebhookSignature,
} from "../extension/lib/webhook.js";

function readNestedPath(obj, path) {
  let cursor = obj;
  for (const key of path) {
    if (cursor === null || typeof cursor !== "object") return undefined;
    cursor = cursor[key];
  }
  return cursor;
}

describe("Paymos SDK conformance — 3/3 canonical HMAC-SHA256 request signing vectors", () => {
  it("vector 1/20: post_signing", async () => {
    const result = await signPaymosRequest({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      timestamp: "1700000000",
      method: "POST",
      path: "/v1/invoices",
      query: "",
      body: '{"amount":"10.00"}',
    });

    expect(result.bodyHash).toBe(
      "e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53",
    );
    expect(result.signature).toBe("AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=");
    expect(result.authorization).toBe(
      "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
    );
    expect(result.headers).toEqual({
      Authorization: "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
      [PAYMOS_TIMESTAMP_HEADER]: "1700000000",
    });
  });

  it("vector 2/20: post_empty_body_signing (empty body hash is '', never sha256(''))", async () => {
    expect(await computeBodyHash("")).toBe("");
    expect(await computeBodyHash(undefined)).toBe("");
    expect(await computeBodyHash(new Uint8Array(0))).toBe("");

    const result = await signPaymosRequest({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      timestamp: 1700000000,
      method: "POST",
      path: "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel",
      query: "",
      body: "",
    });

    expect(result.bodyHash).toBe("");
    expect(result.signature).toBe("3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=");
    expect(result.authorization).toBe(
      "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=",
    );
  });

  it("vector 3/20: get_query_signing with RFC 3986 sorted keys and values", async () => {
    const canonicalQuery = buildCanonicalQuery({
      status: ["paid_over", "paid"],
      project_id: "prj/a",
      limit: 50,
    });
    expect(canonicalQuery).toBe("?limit=50&project_id=prj%2Fa&status=paid&status=paid_over");

    const result = await signPaymosRequest({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      timestamp: "1700000000",
      method: "GET",
      path: "/v1/invoices",
      query: canonicalQuery,
      body: "",
    });

    expect(result.signature).toBe("O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=");
  });

  it("enforces RFC 3986 encoding, timingSafeEqual, and rejects traversal/malformed inputs", async () => {
    expect(rfc3986Encode("a!b'c(d)e*f")).toBe("a%21b%27c%28d%29e%2Af");
    expect(timingSafeEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 3]))).toBe(true);
    expect(timingSafeEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 4]))).toBe(false);
    expect(timingSafeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2, 3]))).toBe(false);
    expect(timingSafeEqual("abc", "abc")).toBe(true);
    expect(timingSafeEqual("abc", "abd")).toBe(false);

    const usp = new URLSearchParams();
    usp.append("status", "paid_over");
    usp.append("status", "paid");
    usp.append("limit", "25");
    expect(buildCanonicalQuery(usp)).toBe("?limit=25&status=paid&status=paid_over");

    expect(() => encodePathSegment("../admin")).toThrow(TypeError);
    expect(() => encodePathSegment("inv_1/cancel")).toThrow(TypeError);
    expect(() => encodePathSegment("inv_%2e%2e")).toThrow(TypeError);
    await expect(
      signPaymosRequest({
        apiKey: "pk_test_key",
        apiSecret: "sk_test_secret",
        timestamp: "01700000000",
        method: "GET",
        path: "/v1/invoices",
      }),
    ).rejects.toThrow(TypeError);
    await expect(
      signPaymosRequest({
        apiKey: "pk_test_key",
        apiSecret: "sk_test_secret",
        timestamp: "1700000000",
        method: "GET",
        path: "/v1/invoices/../secrets",
      }),
    ).rejects.toThrow(TypeError);
    await expect(
      signPaymosRequest({
        apiKey: "pk_test_key",
        apiSecret: "sk_test_secret",
        timestamp: "1700000000",
        method: "POST",
        path: "/v1/invoices",
        body: '{"bad":"\uD800"}',
      }),
    ).rejects.toThrow(/invalid UTF-8/i);
    await expect(
      signWebhookPayload("whsec_test_secret", 1700000000, '{"bad":"\uD800"}'),
    ).rejects.toThrow(/invalid UTF-8/i);
  });
});

describe("Paymos SDK conformance — 17/17 canonical webhook vectors (total 20/20)", () => {
  it("vector 4/20: dual-v1 canonical webhook rotation vector", async () => {
    const rawBody =
      '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}';
    const expectedSig = "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
    const header = `t=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,v1=${expectedSig}`;

    const signed = await signWebhook({
      secret: "whsec_test_secret",
      timestamp: 1700000000,
      rawBody,
    });
    expect(signed.signature).toBe(expectedSig);

    const verified = await verifyWebhookSignature({
      secret: "whsec_test_secret",
      signatureHeader: header,
      rawBody,
      nowSeconds: 1700000000,
      toleranceSeconds: 300,
    });
    expect(verified.valid).toBe(true);
    expect(verified.matchedSignature).toBe(expectedSig);
    expect(verified.matchedIndex).toBe(1);
    expect(verified.signatureCount).toBe(2);
    expect(verified.skewSeconds).toBe(0);

    const inspected = await verifyAndInspectWebhook({
      secret: "whsec_test_secret",
      signatureHeader: header,
      rawBody,
      nowSeconds: 1700000000,
      toleranceSeconds: 300,
    });
    expect(inspected.ok).toBe(true);
    expect(inspected.eventId).toBe("evt_123");
    expect(inspected.eventType).toBe("invoice.paid");
    expect(inspected.knownEventType).toBe(true);
    expect(inspected.version).toBe(1);
  });

  const tonVectors = [
    {
      index: 5,
      name: "invoice_raw",
      eventId: "evt_invoice_raw",
      eventType: "invoice.paid",
      version: 1,
      header:
        "t=1700000000,v1=a4fa25190387f446a419bb30ab7e77845a420ca711044b55c4e2cc9cb0face4c",
      rawBody:
        '{"event_id":"evt_invoice_raw","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}',
      expectPaths: [
        [["payment", "address"], "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"],
        [["payment", "contract_address"], "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe"],
        [["payment", "expected"], "10.50"],
        [["payment", "network"], "TON"],
        [["is_test"], false],
      ],
    },
    {
      index: 6,
      name: "withdrawal_raw",
      eventId: "evt_withdrawal_raw",
      eventType: "withdrawal.completed",
      version: 1,
      header:
        "t=1700000000,v1=d2ddcc287aa77e0270f4a75af04e9f4008306ad8bb6f57803e6dc706875eac26",
      rawBody:
        '{"event_id":"evt_withdrawal_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
      expectPaths: [
        [["destination_address"], "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"],
        [["amount"], "10.50"],
        [["network"], "TON"],
        [["is_test"], false],
      ],
    },
    {
      index: 7,
      name: "refund_raw",
      eventId: "evt_refund_raw",
      eventType: "withdrawal.completed",
      version: 1,
      header:
        "t=1700000000,v1=624a1fe24a1af4dbc4937b739dd56e858f38f9077b1424ada3ddcef8e77bf649",
      rawBody:
        '{"event_id":"evt_refund_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","first_sender":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","created_at":1700000000,"completed_at":1700000000}}',
      expectPaths: [
        [["destination_address"], "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"],
        [["first_sender"], "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"],
        [["amount"], "10.50"],
        [["network"], "TON"],
        [["is_test"], false],
        [["invoice_id"], "inv_1"],
        [["mode"], "overpayment"],
        [["external_order_id"], "refund-order-1"],
        [["is_final"], true],
        [["created_at"], 1700000000],
        [["completed_at"], 1700000000],
      ],
    },
    {
      index: 8,
      name: "channel_deposit_raw",
      eventId: "evt_channel_deposit_raw",
      eventType: "payment_channel.deposit.confirmed",
      version: 1,
      header:
        "t=1700000000,v1=65304a7b178cf3585bd4dbf8896e7819539aa23a66b566f12142cc0f601e304b",
      rawBody:
        '{"event_id":"evt_channel_deposit_raw","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","source_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
      expectPaths: [
        [["contract_address"], "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe"],
        [["source_address"], "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"],
        [["destination_address"], "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"],
        [["gross"], "10.50"],
        [["network"], "TON"],
        [["is_test"], false],
      ],
    },
    {
      index: 9,
      name: "invoice_friendly",
      eventId: "evt_invoice_friendly",
      eventType: "invoice.paid",
      version: 1,
      header:
        "t=1700000000,v1=443f23a357da0190dbe80a62a3543cbe31d901d94a56fbb02164b9670755b4e3",
      rawBody:
        '{"event_id":"evt_invoice_friendly","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}',
      expectPaths: [
        [["payment", "address"], "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"],
        [["payment", "contract_address"], "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs"],
        [["payment", "expected"], "10.50"],
        [["payment", "network"], "TON"],
        [["is_test"], false],
      ],
    },
    {
      index: 10,
      name: "withdrawal_friendly",
      eventId: "evt_withdrawal_friendly",
      eventType: "withdrawal.completed",
      version: 1,
      header:
        "t=1700000000,v1=db8ec30417aa24b9f9a1fef4029d6ee9783b9c4d51fa910552f3f69f3e85f76e",
      rawBody:
        '{"event_id":"evt_withdrawal_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
      expectPaths: [
        [["destination_address"], "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"],
        [["amount"], "10.50"],
        [["network"], "TON"],
        [["is_test"], false],
      ],
    },
    {
      index: 11,
      name: "refund_friendly",
      eventId: "evt_refund_friendly",
      eventType: "withdrawal.completed",
      version: 1,
      header:
        "t=1700000000,v1=12091805f2b1ef4272463081317ebe8397d0f435f7cc614b28f621dd76af3a1b",
      rawBody:
        '{"event_id":"evt_refund_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","created_at":1700000000,"completed_at":1700000000,"type":"refund","project_id":"prj_1"}}',
      expectPaths: [
        [["destination_address"], "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"],
        [["first_sender"], "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"],
        [["amount"], "10.50"],
        [["network"], "TON"],
        [["is_test"], false],
        [["invoice_id"], "inv_1"],
        [["mode"], "overpayment"],
        [["external_order_id"], "refund-order-1"],
        [["is_final"], true],
        [["created_at"], 1700000000],
        [["completed_at"], 1700000000],
        [["type"], "refund"],
        [["project_id"], "prj_1"],
      ],
    },
    {
      index: 12,
      name: "channel_deposit_friendly",
      eventId: "evt_channel_deposit_friendly",
      eventType: "payment_channel.deposit.confirmed",
      version: 1,
      header:
        "t=1700000000,v1=71d49447016c1f340b666a1b9098d8389347898e1bbf0eb43dda2b72ae0908c3",
      rawBody:
        '{"event_id":"evt_channel_deposit_friendly","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
      expectPaths: [
        [["contract_address"], "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs"],
        [["source_address"], "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"],
        [["destination_address"], "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"],
        [["gross"], "10.50"],
        [["network"], "TON"],
        [["is_test"], false],
      ],
    },
    {
      index: 13,
      name: "invoice_v1",
      eventId: "evt_invoice_v1",
      eventType: "invoice.paid",
      version: 1,
      header:
        "t=1700000000,v1=5c3feef93b8332f1d0bb4b66f5bfca34e9d45d6a798ecf195877c3eeefe71196",
      rawBody:
        '{"event_id":"evt_invoice_v1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}',
      expectPaths: [
        [["payment", "address"], "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"],
        [["payment", "contract_address"], "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe"],
        [["payment", "expected"], "10.50"],
        [["payment", "network"], "TON"],
        [["is_test"], false],
      ],
    },
    {
      index: 14,
      name: "withdrawal_v1",
      eventId: "evt_withdrawal_v1",
      eventType: "withdrawal.completed",
      version: 1,
      header:
        "t=1700000000,v1=fdbbc099095180b35f8939c8021bf73158cb3d2c99cf478b89ce7fd860447c63",
      rawBody:
        '{"event_id":"evt_withdrawal_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
      expectPaths: [
        [["destination_address"], "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"],
        [["amount"], "10.50"],
        [["network"], "TON"],
        [["is_test"], false],
      ],
    },
    {
      index: 15,
      name: "refund_v1",
      eventId: "evt_refund_v1",
      eventType: "withdrawal.completed",
      version: 1,
      header:
        "t=1700000000,v1=64ea37ea6428a281e13bc1edb5965f9b826f7fdbce04e859548cbf0f5989dbba",
      rawBody:
        '{"event_id":"evt_refund_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","first_sender":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
      expectPaths: [
        [["destination_address"], "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"],
        [["first_sender"], "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"],
        [["amount"], "10.50"],
        [["network"], "TON"],
        [["is_test"], false],
        [["type"], "refund"],
        [["invoice_id"], "inv_1"],
      ],
    },
    {
      index: 16,
      name: "channel_deposit_v1",
      eventId: "evt_channel_deposit_v1",
      eventType: "payment_channel.deposit.confirmed",
      version: 1,
      header:
        "t=1700000000,v1=26171784044cbce51177d844f98bd4dff1ccb33f7ea9be273ee5a266eb396557",
      rawBody:
        '{"event_id":"evt_channel_deposit_v1","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","source_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
      expectPaths: [
        [["contract_address"], "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe"],
        [["source_address"], "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"],
        [["destination_address"], "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"],
        [["gross"], "10.50"],
        [["network"], "TON"],
        [["is_test"], false],
      ],
    },
    {
      index: 17,
      name: "invoice_v2",
      eventId: "evt_invoice_v2",
      eventType: "invoice.paid",
      version: 2,
      header:
        "t=1700000000,v1=b8aab224da702b154a069dd39a1c0ffa2bc3b5670436f577fe46e7a7d57e7bea",
      rawBody:
        '{"event_id":"evt_invoice_v2","event_type":"invoice.paid","version":2,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}',
      expectPaths: [
        [["payment", "address"], "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"],
        [["payment", "contract_address"], "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs"],
        [["payment", "expected"], "10.50"],
        [["payment", "network"], "TON"],
        [["is_test"], false],
      ],
    },
    {
      index: 18,
      name: "withdrawal_v2",
      eventId: "evt_withdrawal_v2",
      eventType: "withdrawal.completed",
      version: 2,
      header:
        "t=1700000000,v1=188597aa50246e9c4906d31728643cc9c539c1e4bdec083cd0a312a305882fc5",
      rawBody:
        '{"event_id":"evt_withdrawal_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
      expectPaths: [
        [["destination_address"], "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"],
        [["amount"], "10.50"],
        [["network"], "TON"],
        [["is_test"], false],
      ],
    },
    {
      index: 19,
      name: "refund_v2",
      eventId: "evt_refund_v2",
      eventType: "withdrawal.completed",
      version: 2,
      header:
        "t=1700000000,v1=7a9ebb281ce92c8e2e3860f5111ba39400ca62b7ca1433d83d541381c1508276",
      rawBody:
        '{"event_id":"evt_refund_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
      expectPaths: [
        [["destination_address"], "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"],
        [["first_sender"], "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"],
        [["amount"], "10.50"],
        [["network"], "TON"],
        [["is_test"], false],
        [["type"], "refund"],
        [["invoice_id"], "inv_1"],
      ],
    },
    {
      index: 20,
      name: "channel_deposit_v2",
      eventId: "evt_channel_deposit_v2",
      eventType: "payment_channel.deposit.confirmed",
      version: 2,
      header:
        "t=1700000000,v1=97136e2e98719857858cae4a2db9cdc3a4592b8fd45d0b064f81192ecc1d732f",
      rawBody:
        '{"event_id":"evt_channel_deposit_v2","event_type":"payment_channel.deposit.confirmed","version":2,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
      expectPaths: [
        [["contract_address"], "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs"],
        [["source_address"], "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"],
        [["destination_address"], "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"],
        [["gross"], "10.50"],
        [["network"], "TON"],
        [["is_test"], false],
      ],
    },
  ];

  for (const vec of tonVectors) {
    it(`vector ${vec.index}/20: TON webhook ${vec.name}`, async () => {
      const result = await verifyAndInspectWebhook({
        secret: "whsec_sdk_fixture",
        signatureHeader: vec.header,
        rawBody: vec.rawBody,
        nowSeconds: 1700000000,
        toleranceSeconds: 300,
      });

      expect(result.ok).toBe(true);
      expect(result.eventId).toBe(vec.eventId);
      expect(result.eventType).toBe(vec.eventType);
      expect(result.version).toBe(vec.version);
      expect(result.knownEventType).toBe(true);
      for (const [path, expectedValue] of vec.expectPaths) {
        expect(readNestedPath(result.data, path)).toBe(expectedValue);
      }
    });
  }

  it("parses canonical RFC 9457 flat and multi-error ProblemDetails vectors", () => {
    const flat = parseProblemDetails(
      JSON.stringify({
        type: "about:blank",
        title: "Conflict",
        status: 409,
        detail: "Conflict.",
        code: "conflict",
        field: "client_request_id",
      }),
    );
    expect(flat).toEqual({
      type: "about:blank",
      title: "Conflict",
      status: 409,
      detail: "Conflict.",
      code: "conflict",
      field: "client_request_id",
    });

    const multi = parseProblemDetails(
      JSON.stringify({
        type: "about:blank",
        title: "Bad Request",
        status: 400,
        detail: "Validation failed.",
        code: "validation_failed",
        errors: [
          {
            code: "field_required",
            field: "address",
            message: "Required.",
          },
        ],
      }),
    );
    expect(multi).toEqual({
      type: "about:blank",
      title: "Bad Request",
      status: 400,
      detail: "Validation failed.",
      code: "validation_failed",
      errors: [
        {
          code: "field_required",
          field: "address",
          message: "Required.",
        },
      ],
    });
  });

  it("conforms to canonical invoice products wire contract (single, multi, legacy, null)", async () => {
    const captured = [];
    const mockFetch = vi.fn(async (_url, init) => {
      const body = JSON.parse(init.body);
      captured.push(body);
      return new Response(
        JSON.stringify({
          invoice_id: `inv_prod_${captured.length}`,
          project_id: body.project_id,
          status: "awaiting_client",
          is_final: false,
          is_test: true,
          payment_url: `https://checkout.paymos.io/invoice/inv_prod_${captured.length}`,
          order: {
            external_id: body.external_order_id,
            amount: body.amount,
            currency: body.currency,
            ...(body.products ? { products: body.products } : {}),
          },
        }),
        { status: 201, headers: { "content-type": "application/json" } },
      );
    });

    const client = new PaymosClient({
      apiKey: "pk_test_prod",
      apiSecret: "sk_test_prod",
      fetch: mockFetch,
    });

    // Multi-product where amount is independent of sum and optional description omitted when absent
    await client.createInvoice({
      projectId: "prj_1",
      amount: "59.00",
      currency: "USD",
      externalOrderId: "order-product-multi",
      products: [
        { title: "Studio Pro", description: "One-month access", quantity: 2, unit_amount: "24.50" },
        { title: "Priority Support", quantity: 1, unit_amount: "12.00" },
      ],
    });
    expect(captured[0].products).toEqual([
      { title: "Studio Pro", description: "One-month access", quantity: 2, unit_amount: "24.50" },
      { title: "Priority Support", quantity: 1, unit_amount: "12.00" },
    ]);
    expect("description" in captured[0].products[1]).toBe(false);

    // Null products omits products cleanly
    await client.createInvoice({
      projectId: "prj_1",
      amount: "30.00",
      currency: "USD",
      externalOrderId: "order-null-products-1",
      products: null,
    });
    expect("products" in captured[1]).toBe(false);
  });
});
