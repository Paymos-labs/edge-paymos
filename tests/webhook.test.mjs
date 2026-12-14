import { describe, expect, it } from "vitest";
import {
  parseWebhookSignatureHeader,
  signWebhook,
  verifyAndInspectWebhook,
  verifyWebhookSignature,
} from "../extension/lib/webhook.js";

describe("Offline Paymos webhook verifier (strictly X-Webhook-Signature)", () => {
  const sampleBody =
    '{"event_id":"evt_sample_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid"}}';

  it("verifies a valid single-v1 webhook signature via canonical X-Webhook-Signature header", async () => {
    const signed = await signWebhook({
      secret: "whsec_primary_key",
      timestamp: 1700000000,
      rawBody: sampleBody,
    });

    const resHeaders = await verifyWebhookSignature({
      secret: "whsec_primary_key",
      headers: new Headers({ "X-Webhook-Signature": signed.header }),
      rawBody: sampleBody,
      nowSeconds: 1700000020,
    });
    expect(resHeaders.valid).toBe(true);
    expect(resHeaders.matchedIndex).toBe(0);
    expect(resHeaders.skewSeconds).toBe(20);

    const resPlain = await verifyWebhookSignature({
      secret: "whsec_primary_key",
      headers: { "x-webhook-signature": signed.header },
      rawBody: sampleBody,
      nowSeconds: 1700000020,
    });
    expect(resPlain.valid).toBe(true);
    expect(resPlain.matchedIndex).toBe(0);

    const resWrongHeader = await verifyWebhookSignature({
      secret: "whsec_primary_key",
      headers: { "X-Custom-Signature": signed.header },
      rawBody: sampleBody,
      nowSeconds: 1700000020,
    });
    expect(resWrongHeader.valid).toBe(false);
    expect(resWrongHeader.reason).toBe("missing_signature");
  });

  it("supports dual v1= signatures and secret-array rotation", async () => {
    const signed = await signWebhook({
      secret: "whsec_new_secret",
      secondarySecret: "whsec_old_secret",
      timestamp: 1700000000,
      rawBody: sampleBody,
    });

    const matchedOld = await verifyWebhookSignature({
      secret: ["whsec_unrelated", "whsec_old_secret"],
      signatureHeader: signed.header,
      rawBody: sampleBody,
      nowSeconds: 1700000010,
      toleranceSeconds: 300,
    });
    expect(matchedOld.valid).toBe(true);
    expect(matchedOld.matchedIndex).toBe(1);
    expect(matchedOld.matchedSecretIndex).toBe(1);
    expect(matchedOld.signatureCount).toBe(2);
  });

  it("rejects expired timestamps and future timestamp skew outside tolerance", async () => {
    const signed = await signWebhook({
      secret: "whsec_primary_key",
      timestamp: 1700000000,
      rawBody: sampleBody,
    });

    const expired = await verifyWebhookSignature({
      secret: "whsec_primary_key",
      signatureHeader: signed.header,
      rawBody: sampleBody,
      nowSeconds: 1700000301,
      toleranceSeconds: 300,
    });
    expect(expired.valid).toBe(false);
    expect(expired.reason).toBe("timestamp_expired");
    expect(expired.skewSeconds).toBe(301);

    const future = await verifyWebhookSignature({
      secret: "whsec_primary_key",
      signatureHeader: signed.header,
      rawBody: sampleBody,
      nowSeconds: 1699999699,
      toleranceSeconds: 300,
    });
    expect(future.valid).toBe(false);
    expect(future.reason).toBe("timestamp_future");
    expect(future.skewSeconds).toBe(301);

    const atBoundary = await verifyWebhookSignature({
      secret: "whsec_primary_key",
      signatureHeader: signed.header,
      rawBody: sampleBody,
      nowSeconds: 1700000300,
      toleranceSeconds: 300,
    });
    expect(atBoundary.valid).toBe(true);
  });

  it("rejects wrong secret, tampered payload, and never leaks secret in result", async () => {
    const secret = "whsec_TopSecretDoNotLeak_998877";
    const signed = await signWebhook({
      secret,
      timestamp: 1700000000,
      rawBody: sampleBody,
    });

    const wrongSecret = await verifyAndInspectWebhook({
      secret: "whsec_wrong_secret_12345",
      signatureHeader: signed.header,
      rawBody: sampleBody,
      nowSeconds: 1700000000,
    });
    expect(wrongSecret.ok).toBe(false);
    expect(wrongSecret.reason).toBe("signature_mismatch");
    expect(JSON.stringify(wrongSecret)).not.toContain("whsec_wrong_secret_12345");
    expect(JSON.stringify(wrongSecret)).not.toContain(secret);

    const tampered = await verifyWebhookSignature({
      secret,
      signatureHeader: signed.header,
      rawBody: sampleBody.replace("inv_1", "inv_2"),
      nowSeconds: 1700000000,
    });
    expect(tampered.valid).toBe(false);
    expect(tampered.reason).toBe("signature_mismatch");
  });

  it("rejects empty secret safely via constant-time dummy verification path", async () => {
    const signed = await signWebhook({
      secret: "whsec_any",
      timestamp: 1700000000,
      rawBody: sampleBody,
    });
    const res = await verifyWebhookSignature({
      secret: "   ",
      signatureHeader: signed.header,
      rawBody: sampleBody,
      nowSeconds: 1700000000,
    });
    expect(res.valid).toBe(false);
    expect(res.reason).toBe("empty_secret");
  });

  it("verifies multi-byte Unicode UTF-8 webhook bodies (emoji, Cyrillic, CJK) as string and Uint8Array", async () => {
    const unicodeBody = JSON.stringify({
      event_id: "evt_unicode_1",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: 1700000000,
      data: {
        invoice_id: "inv_u1",
        note: "Оплата заказа 東京 💎",
      },
    });

    const signed = await signWebhook({
      secret: "whsec_unicode_secret",
      timestamp: 1700000000,
      rawBody: unicodeBody,
    });

    const fromString = await verifyAndInspectWebhook({
      secret: "whsec_unicode_secret",
      signatureHeader: signed.header,
      rawBody: unicodeBody,
      nowSeconds: 1700000000,
    });
    expect(fromString.ok).toBe(true);
    expect(fromString.data.note).toBe("Оплата заказа 東京 💎");

    const bytes = new TextEncoder().encode(unicodeBody);
    const fromBytes = await verifyAndInspectWebhook({
      secret: "whsec_unicode_secret",
      signatureHeader: signed.header,
      rawBody: bytes,
      nowSeconds: 1700000000,
    });
    expect(fromBytes.ok).toBe(true);
    expect(fromBytes.data.note).toBe("Оплата заказа 東京 💎");
  });

  it("rejects malformed headers, duplicate casing headers, oversized bodies, and prototype pollution", async () => {
    const validHex = "a".repeat(64);
    expect(parseWebhookSignatureHeader(`t=01700000000,v1=${validHex}`)).toBeNull();
    expect(parseWebhookSignatureHeader(`t=1700000000, v1=${validHex}`)).toBeNull();
    expect(parseWebhookSignatureHeader(`t=1700000000,v1=${"A".repeat(64)}`)).toBeNull();
    expect(parseWebhookSignatureHeader(`t=1700000000,v2=${validHex}`)).toBeNull();
    expect(parseWebhookSignatureHeader(`t=1700000000,t=1700000000,v1=${validHex}`)).toBeNull();
    expect(parseWebhookSignatureHeader("t=1700000000")).toBeNull();

    const signed = await signWebhook({
      secret: "whsec_k1",
      timestamp: 1700000000,
      rawBody: sampleBody,
    });

    const dupHeaders = await verifyWebhookSignature({
      secret: "whsec_k1",
      headers: {
        "X-Webhook-Signature": signed.header,
        "x-webhook-signature": signed.header,
      },
      rawBody: sampleBody,
      nowSeconds: 1700000000,
    });
    expect(dupHeaders.valid).toBe(false);
    expect(dupHeaders.reason).toBe("malformed_header");

    const oversized = await verifyWebhookSignature({
      secret: "whsec_k1",
      signatureHeader: signed.header,
      rawBody: sampleBody,
      maxBodyBytes: 16,
      nowSeconds: 1700000000,
    });
    expect(oversized.valid).toBe(false);
    expect(oversized.reason).toBe("payload_too_large");

    const polluted =
      '{"event_id":"evt_p","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"__proto__":{"polluted":true}}}';
    const pollutedSig = await signWebhook({
      secret: "whsec_k1",
      timestamp: 1700000000,
      rawBody: polluted,
    });
    const inspected = await verifyAndInspectWebhook({
      secret: "whsec_k1",
      signatureHeader: pollutedSig.header,
      rawBody: polluted,
      nowSeconds: 1700000000,
    });
    expect(inspected.ok).toBe(false);
    expect(inspected.stage).toBe("payload");
    expect(inspected.reason).toBe("unsafe_json_payload");

    const badUtf8 = new Uint8Array([0xff, 0xfe, 0xfd]);
    const badUtf8Sig = await signWebhook({
      secret: "whsec_k1",
      timestamp: 1700000000,
      rawBody: badUtf8,
    });
    const badUtf8Res = await verifyAndInspectWebhook({
      secret: "whsec_k1",
      signatureHeader: badUtf8Sig.header,
      rawBody: badUtf8,
      nowSeconds: 1700000000,
    });
    expect(badUtf8Res.ok).toBe(false);
    expect(badUtf8Res.reason).toBe("invalid_utf8");
  });
});
