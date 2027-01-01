import { describe, expect, it } from "vitest";
import {
  CRYPTO_ASSET_INFO,
  CRYPTO_INVOICE_DECIMALS,
  EXTENSION_VERSION,
  FIAT_MINOR_UNITS,
  NETWORK_METADATA,
  PAYMOS_API_ORIGIN,
  PAYMOS_CHECKOUT_ORIGIN,
  PAYMOS_CRYPTO_ASSETS,
  PAYMOS_CURRENCIES,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_DEPOSIT_ONLY_NETWORKS,
  PAYMOS_FIAT_CURRENCIES,
  PAYMOS_GOLD_BACKED_ASSETS,
  PAYMOS_ID_PREFIXES,
  PAYMOS_INVOICE_STATUSES,
  PAYMOS_SANDBOX_SIMULATION_STAGES,
  PAYMOS_STABLECOINS,
  PAYMOS_USER_AGENT,
  PAYMOS_WEBHOOK_EVENTS,
  PAYMOS_WITHDRAWAL_NETWORKS,
  buildHostedCheckoutUrl,
  getCryptoInvoiceDecimals,
  getFiatMinorUnits,
  getSupportedNetworksForAsset,
  isAssetSupportedOnNetwork,
  isPaymosDepositNetwork,
  isPaymosDepositOnlyNetwork,
  isPaymosGoldBackedAsset,
  isPaymosStablecoin,
  isPaymosWithdrawalNetwork,
  validateAmountForCurrency,
} from "../extension/lib/constants.js";

describe("Paymos canonical currencies, minor units, crypto precision, and 13 networks", () => {
  it("tracks 4 stablecoins separately from 1 gold-backed asset (XAUT)", () => {
    expect(PAYMOS_STABLECOINS).toEqual(["USDT", "USDC", "USD1", "DAI"]);
    expect(PAYMOS_GOLD_BACKED_ASSETS).toEqual(["XAUT"]);
    expect(PAYMOS_CRYPTO_ASSETS).toEqual(["USDT", "USDC", "USD1", "DAI", "XAUT"]);

    for (const coin of PAYMOS_STABLECOINS) {
      expect(isPaymosStablecoin(coin)).toBe(true);
      expect(isPaymosGoldBackedAsset(coin)).toBe(false);
      expect(CRYPTO_ASSET_INFO[coin].category).toBe("stablecoin");
      expect(CRYPTO_INVOICE_DECIMALS[coin]).toBe(2);
      expect(getCryptoInvoiceDecimals(coin)).toBe(2);
    }

    const goldAsset = "XAUT";
    expect(isPaymosStablecoin(goldAsset)).toBe(false);
    expect(isPaymosGoldBackedAsset(goldAsset)).toBe(true);
    expect(CRYPTO_ASSET_INFO.XAUT.category).toBe("gold_backed");
    expect(CRYPTO_INVOICE_DECIMALS.XAUT).toBe(6);
    expect(getCryptoInvoiceDecimals(goldAsset)).toBe(6);
  });

  it("pins all 45 ISO 4217 fiat currencies and exact minor-unit counts (0, 2, 3)", () => {
    expect(PAYMOS_FIAT_CURRENCIES).toHaveLength(45);
    expect(PAYMOS_CURRENCIES).toHaveLength(50);

    const zeroDecimal = ["JPY", "KRW", "VND", "CLP"];
    const threeDecimal = ["BHD", "KWD"];
    const twoDecimal = PAYMOS_FIAT_CURRENCIES.filter(
      (c) => !zeroDecimal.includes(c) && !threeDecimal.includes(c),
    );
    expect(twoDecimal).toHaveLength(39);

    for (const code of zeroDecimal) {
      expect(FIAT_MINOR_UNITS[code]).toBe(0);
      expect(getFiatMinorUnits(code)).toBe(0);
      expect(validateAmountForCurrency("1500", code).valid).toBe(true);
      expect(validateAmountForCurrency("1500.5", code).valid).toBe(false);
      expect(validateAmountForCurrency("1500.00", code).valid).toBe(false);
    }

    for (const code of threeDecimal) {
      expect(FIAT_MINOR_UNITS[code]).toBe(3);
      expect(getFiatMinorUnits(code)).toBe(3);
      expect(validateAmountForCurrency("12.345", code).valid).toBe(true);
      expect(validateAmountForCurrency("12.34", code).valid).toBe(true);
      expect(validateAmountForCurrency("12.3456", code).valid).toBe(false);
    }

    for (const code of twoDecimal) {
      expect(FIAT_MINOR_UNITS[code]).toBe(2);
      expect(getFiatMinorUnits(code)).toBe(2);
      expect(validateAmountForCurrency("47.00", code).valid).toBe(true);
      expect(validateAmountForCurrency("47.001", code).valid).toBe(false);
    }

    expect(getFiatMinorUnits("USDT")).toBeNull();
    expect(getFiatMinorUnits("BTC")).toBeNull();
  });

  it("enforces exact Paymos crypto invoice precision (2dp for USDT/USDC/USD1/DAI, 6dp for XAUT)", () => {
    for (const coin of PAYMOS_STABLECOINS) {
      expect(validateAmountForCurrency("10.25", coin).valid).toBe(true);
      expect(validateAmountForCurrency("10", coin).valid).toBe(true);
      expect(validateAmountForCurrency("10.125", coin).valid).toBe(false);
    }

    expect(validateAmountForCurrency("0.000125", "XAUT").valid).toBe(true);
    expect(validateAmountForCurrency("1.5", "XAUT").valid).toBe(true);
    expect(validateAmountForCurrency("0.0001255", "XAUT").valid).toBe(false);

    expect(validateAmountForCurrency("0", "USD").valid).toBe(false);
    expect(validateAmountForCurrency("0.00", "USDT").valid).toBe(false);
    expect(validateAmountForCurrency("-10.00", "USD").valid).toBe(false);
    expect(validateAmountForCurrency("10.00", "BTC").valid).toBe(false);
    expect(validateAmountForCurrency("abc", "USD").valid).toBe(false);
  });

  it("pins 13 mainnet deposit networks, 11 withdrawal networks (NEAR/SUI deposit-only), and exact asset matrix", () => {
    expect(PAYMOS_DEPOSIT_NETWORKS).toEqual([
      "TRC20",
      "ERC20",
      "BEP20",
      "POLYGON",
      "ARBITRUM",
      "OPTIMISM",
      "BASE",
      "TON",
      "AVAX",
      "SOL",
      "NEAR",
      "SUI",
      "PLASMA",
    ]);
    expect(PAYMOS_DEPOSIT_NETWORKS).toHaveLength(13);
    expect(PAYMOS_WITHDRAWAL_NETWORKS).toHaveLength(11);
    expect(PAYMOS_DEPOSIT_ONLY_NETWORKS).toEqual(["NEAR", "SUI"]);

    expect(isPaymosDepositNetwork("TRC20")).toBe(true);
    expect(isPaymosDepositNetwork("TRON")).toBe(false);
    expect(isPaymosDepositNetwork("tron")).toBe(false);

    expect(isPaymosWithdrawalNetwork("NEAR")).toBe(false);
    expect(isPaymosWithdrawalNetwork("SUI")).toBe(false);
    expect(isPaymosDepositOnlyNetwork("NEAR")).toBe(true);
    expect(isPaymosDepositOnlyNetwork("SUI")).toBe(true);
    expect(NETWORK_METADATA.NEAR.withdrawalsSupported).toBe(false);
    expect(NETWORK_METADATA.SUI.withdrawalsSupported).toBe(false);
    expect(isPaymosWithdrawalNetwork("TRC20")).toBe(true);

    expect(getSupportedNetworksForAsset("USDT")).toHaveLength(11);
    expect(getSupportedNetworksForAsset("USDC")).toHaveLength(10);
    expect(getSupportedNetworksForAsset("USD1")).toEqual(["ERC20", "SOL"]);
    expect(getSupportedNetworksForAsset("DAI")).toEqual(["ERC20"]);
    expect(getSupportedNetworksForAsset("XAUT")).toEqual(["ERC20"]);

    expect(isAssetSupportedOnNetwork("USDT", "TRC20")).toBe(true);
    expect(isAssetSupportedOnNetwork("USDC", "TRC20")).toBe(false);
    expect(isAssetSupportedOnNetwork("USDC", "BASE")).toBe(true);
    expect(isAssetSupportedOnNetwork("USDT", "BASE")).toBe(false);
    expect(isAssetSupportedOnNetwork("USDC", "SUI")).toBe(true);
    expect(isAssetSupportedOnNetwork("XAUT", "ERC20")).toBe(true);
    expect(isAssetSupportedOnNetwork("XAUT", "SOL")).toBe(false);
  });

  it("builds canonical hosted checkout URLs (https://checkout.paymos.io/invoice/{id}) and rejects malformed IDs", () => {
    expect(PAYMOS_API_ORIGIN).toBe("https://api.paymos.io");
    expect(PAYMOS_CHECKOUT_ORIGIN).toBe("https://checkout.paymos.io");
    expect(buildHostedCheckoutUrl("inv_74BPZFhr9qy9Uz2fbRkdJX")).toBe(
      "https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX",
    );
    expect(() => buildHostedCheckoutUrl("not_an_invoice")).toThrow(TypeError);
    expect(() => buildHostedCheckoutUrl("inv_1/../evil")).toThrow(TypeError);
  });

  it("pins canonical Edge user agent, statuses, simulation stages, webhook events, and ID prefixes", () => {
    expect(EXTENSION_VERSION).toMatch(/^\d+\.\d+\.\d+$/);
    expect(PAYMOS_USER_AGENT).toMatch(/^paymos-edge\/\d+\.\d+\.\d+$/);
    expect(PAYMOS_INVOICE_STATUSES).toHaveLength(9);
    expect(PAYMOS_SANDBOX_SIMULATION_STAGES).toEqual([
      "paid",
      "overpaid",
      "underpay",
      "cancel",
      "paid_late",
    ]);
    expect(PAYMOS_WEBHOOK_EVENTS).toHaveLength(18);
    expect(PAYMOS_ID_PREFIXES.paymentKey).toBe("pk_");
    expect(PAYMOS_ID_PREFIXES.payoutKey).toBe("rk_");
    expect(PAYMOS_ID_PREFIXES.apiSecret).toBe("sk_");
    expect(PAYMOS_ID_PREFIXES.webhookSecret).toBe("whsec_");
  });
});
