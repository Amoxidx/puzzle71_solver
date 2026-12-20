import { test, expect, type Page } from "@playwright/test";

const DESTINATION = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";
const TXID = "a".repeat(64);
const TXID_B = "b".repeat(64);
const HIT = { bitcoin_address: "1PWo3JeB9jrGwfHDNpdGK54CRas7fsVzXU", saved_filename: "FOUND_KEY.txt", timestamp_unix: 1, storage_pending: false };
const SUMMARY = { network: "bitcoin", destination: DESTINATION, input_count: 3, total_input_sat: 710000000, output_sat: 709400000, fee_sat: 600000, vsize: 300, effective_fee_rate_sat_vb: 2000, txid: TXID, excluded_dust_count: 55, excluded_dust_sat: 184686 };
type Live = { claim: unknown; hit: unknown; claim_busy: boolean; last_error: string | null };
type Mode = "ok" | "abort" | "null" | "truncated" | "badfield";

function statusPayload(live: Live) {
  return {
    is_running: false, mode: "HIGH", total_keys_tested: "16777216", total_blocks_tested: 1,
    current_keys_per_sec: 0, avg_keys_per_sec: 1000000, estimated_package_power_watts: 20,
    estimated_soc_temp_celsius: 55, process_cpu_load_pct: 2, runtime_secs: 10,
    target_gpu_duty_pct: 85, last_gpu_active_ms: 850, last_throttle_sleep_ms: 150,
    checkpoint_saved_timestamp: 1, ...live,
  };
}

// Every /api/* answer is mocked; `ctl.mode` switches the status endpoint between healthy, failing and `null`.
async function open(page: Page, claim: unknown = "AwaitingOwner", hit: unknown = HIT) {
  const live: Live = { claim, hit, claim_busy: false, last_error: null };
  const ctl = { mode: "ok" as Mode, statusCalls: 0 };
  await page.route("**/api/status", (route) => {
    ctl.statusCalls += 1;
    if (ctl.mode === "abort") return route.abort();
    if (ctl.mode === "null") return route.fulfill({ status: 200, contentType: "application/json", body: "null" });
    if (ctl.mode === "truncated") return route.fulfill({ status: 200, contentType: "application/json", body: '{"is_running":false,"mode":"HI' });
    if (ctl.mode === "badfield") {
      // valid JSON object, but the preview summary lacks effective_fee_rate_sat_vb, so updateUI throws while rendering it
      const { effective_fee_rate_sat_vb: _omit, ...broken } = SUMMARY;
      return route.fulfill({ json: statusPayload({ ...live, claim: { Prepared: { summary: broken } } }) });
    }
    return route.fulfill({ json: statusPayload(live) });
  });
  await page.goto("/");
  if (hit) await expect(page.locator("#claim-panel")).toBeVisible();
  return { live, ctl };
}

async function prepare(page: Page, live: Live, summary = SUMMARY) {
  await page.route("**/api/claim/prepare", async (route) => {
    live.claim = { Prepared: { summary } };
    await route.fulfill({ json: { summary } });
  });
  await page.locator("#claim-destination").fill(summary.destination);
  await page.locator("#btn-claim-prepare").click();
  await expect(page.locator("#btn-claim-confirm")).toBeEnabled();
}

async function goOffline(page: Page, ctl: { mode: Mode }, mode: Mode = "abort") {
  ctl.mode = mode;
  await expect(page.locator("#status-text")).toHaveText("VERBINDUNG GETRENNT");
}

const D1_CASES: { name: string; reply: { status: number; contentType: string; body: string } }[] = [
  { name: "truncated 200 body", reply: { status: 200, contentType: "application/json", body: `{"txid":"${TXID.slice(0, 20)}` } },
  { name: "success with a foreign txid", reply: { status: 200, contentType: "application/json", body: JSON.stringify({ txid: TXID_B }) } },
  { name: "success without a txid", reply: { status: 200, contentType: "application/json", body: JSON.stringify({ status: "ok" }) } },
];

for (const c of D1_CASES) {
  test(`D1 ${c.name} is unclear, never Eingereicht, and never re-posts`, async ({ page }) => {
    const { live } = await open(page);
    await prepare(page, live);
    let posts = 0;
    await page.route("**/api/claim/confirm", async (route) => {
      posts += 1;
      await route.fulfill(c.reply);
    });
    await page.locator("#btn-claim-confirm").click();
    await expect(page.locator("#claim-confirm-error")).toContainText("nicht erneut senden");
    await expect(page.locator("#claim-result-status")).not.toHaveText("Eingereicht");
    await expect(page.locator("#claim-result-txid")).not.toHaveText(TXID_B);
    await expect(page.locator("#btn-claim-confirm")).toBeDisabled();
    await page.waitForTimeout(2500); // several polls; the status (still Prepared) decides, nothing is re-sent
    await expect(page.locator("#claim-result-status")).not.toHaveText("Eingereicht");
    await expect(page.locator("#btn-claim-confirm")).toBeDisabled();
    expect(posts).toBe(1);
  });
}

test("D1 the next valid status after an unclear answer decides the state", async ({ page }) => {
  const { live } = await open(page);
  await prepare(page, live);
  await page.route("**/api/claim/confirm", (route) => route.fulfill({ status: 200, contentType: "application/json", body: "{" }));
  await page.locator("#btn-claim-confirm").click();
  await expect(page.locator("#claim-confirm-error")).toContainText("Antwort unlesbar");
  live.claim = { Submitted: { txid: TXID, submitted_at_unix: 1 } };
  await expect(page.locator("#claim-result-status")).toHaveText("Eingereicht");
  await expect(page.locator("#claim-result-txid")).toHaveText(TXID);
  await expect(page.locator("#claim-confirm-error")).toBeEmpty();
});

test("D2 three failed polls after a valid preview lock Send and Prepare and show the age in the panel", async ({ page }) => {
  const { live, ctl } = await open(page);
  await prepare(page, live);
  await goOffline(page, ctl);
  await expect(page.locator("#claim-connection-notice")).toHaveText(/^Verbindung getrennt – Stand von \d{2}:\d{2}:\d{2}$/);
  await expect(page.locator("#btn-claim-confirm")).toBeDisabled();
  await expect(page.locator("#btn-claim-prepare")).toBeDisabled();
});

test("D2 four null status answers raise the offline warning", async ({ page }) => {
  const { live, ctl } = await open(page);
  await prepare(page, live);
  await goOffline(page, ctl, "null");
  await expect(page.locator("#claim-connection-notice")).toContainText("Verbindung getrennt – Stand von");
  await expect(page.locator("#btn-claim-confirm")).toBeDisabled();
});

test("D2 a hanging status request is aborted and later polls continue", async ({ page }) => {
  const { live } = await open(page, { Submitted: { txid: TXID } });
  let calls = 0;
  await page.route("**/api/status", (route) => {
    calls += 1;
    if (calls === 1) return; // never answered
    return route.fulfill({ json: statusPayload(live) });
  });
  await expect.poll(() => calls, { timeout: 15_000 }).toBeGreaterThanOrEqual(3);
  live.claim = { Confirmed: { txid: TXID, block_height: 321 } };
  await expect(page.locator("#claim-result-status")).toHaveText("Bestätigt in Block 321");
});

test("D2 reconnect with the same prepared txid frees Send again", async ({ page }) => {
  const { live, ctl } = await open(page);
  await prepare(page, live);
  await goOffline(page, ctl);
  await expect(page.locator("#btn-claim-confirm")).toBeDisabled();
  ctl.mode = "ok";
  await expect(page.locator("#status-text")).toHaveText("TREFFER — SUCHE BEENDET");
  await expect(page.locator("#claim-connection-notice")).toBeEmpty();
  await expect(page.locator("#btn-claim-confirm")).toBeEnabled();
  await expect(page.locator("#btn-claim-prepare")).toBeEnabled();
});

test("D2 reconnect with another txid keeps Send locked", async ({ page }) => {
  const { live, ctl } = await open(page);
  await prepare(page, live);
  await goOffline(page, ctl);
  await expect(page.locator("#btn-claim-confirm")).toBeDisabled();
  live.claim = { Prepared: { summary: { ...SUMMARY, txid: TXID_B } } };
  ctl.mode = "ok";
  await expect(page.locator("#claim-connection-notice")).toBeEmpty();
  await expect(page.locator("#btn-claim-prepare")).toBeEnabled();
  await page.waitForTimeout(1800);
  await expect(page.locator("#btn-claim-confirm")).toBeDisabled();
});

test("D2 reconnect without a preparation keeps Send locked, even if the old txid returns later", async ({ page }) => {
  const { live, ctl } = await open(page);
  await prepare(page, live);
  await goOffline(page, ctl);
  await expect(page.locator("#btn-claim-confirm")).toBeDisabled();
  live.claim = "AwaitingOwner";
  ctl.mode = "ok";
  await expect(page.locator("#claim-connection-notice")).toBeEmpty();
  await expect(page.locator("#claim-step-summary")).toBeHidden();
  await expect(page.locator("#btn-claim-confirm")).toBeDisabled();
  live.claim = { Prepared: { summary: SUMMARY } }; // stored preview seen again: not authorised in this tab
  await expect(page.locator("#claim-step-summary")).toBeVisible();
  await page.waitForTimeout(1800);
  await expect(page.locator("#btn-claim-confirm")).toBeDisabled();
});

for (const [name, claim, base] of [
  ["Confirmed", { Confirmed: { txid: TXID, block_height: 100 } }, "Bestätigt in Block 100"],
  ["Submitted", { Submitted: { txid: TXID, submitted_at_unix: 1 } }, "Eingereicht"],
] as const) {
  test(`D2 a displayed ${name} state carries the age hint while disconnected`, async ({ page }) => {
    const { ctl } = await open(page, claim);
    const status = page.locator("#claim-result-status");
    await expect(status).toHaveText(base);
    await goOffline(page, ctl);
    await expect(status).toHaveText(new RegExp(`^${base} · Verbindung getrennt – Stand von \\d{2}:\\d{2}:\\d{2}$`));
    ctl.mode = "ok";
    await expect(status).toHaveText(base);
  });
}

test("D3 the hit banner disappears when a valid status reports hit=null", async ({ page }) => {
  const { live } = await open(page);
  await expect(page.locator("#hit-alert")).toBeVisible();
  await expect(page.locator("#hit-filename")).toHaveText("FOUND_KEY.txt");
  live.hit = null;
  live.claim = null;
  await expect(page.locator("#claim-panel")).toBeHidden();
  await expect(page.locator("#hit-alert")).toBeHidden();
});

test("D2 valid JSON objects that make updateUI fail count as failures: offline warning and Send locked", async ({ page }) => {
  const { live, ctl } = await open(page);
  await prepare(page, live);
  await goOffline(page, ctl, "badfield");
  await expect(page.locator("#claim-connection-notice")).toContainText("Verbindung getrennt – Stand von");
  await expect(page.locator("#btn-claim-confirm")).toBeDisabled();
  await expect(page.locator("#btn-claim-prepare")).toBeDisabled();
});

test("D2 truncated 200 status bodies count as failures: offline warning and Send locked", async ({ page }) => {
  const { live, ctl } = await open(page);
  await prepare(page, live);
  await goOffline(page, ctl, "truncated");
  await expect(page.locator("#claim-connection-notice")).toContainText("Verbindung getrennt – Stand von");
  await expect(page.locator("#btn-claim-confirm")).toBeDisabled();
  await expect(page.locator("#btn-claim-prepare")).toBeDisabled();
});

test("renderClaim early returns drop the stale result view: no age hint is painted on a hidden old result", async ({ page }) => {
  const { live, ctl } = await open(page, { Confirmed: { txid: TXID, block_height: 100 } });
  await expect(page.locator("#claim-result-status")).toHaveText("Bestätigt in Block 100");
  live.hit = null;
  live.claim = null;
  await expect(page.locator("#claim-panel")).toBeHidden();
  await goOffline(page, ctl);
  await expect(page.locator("#claim-result-status")).not.toContainText("Verbindung getrennt");
});
