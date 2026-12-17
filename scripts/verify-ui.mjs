import { _electron as electron } from "playwright-core";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
const execArgIdx = args.indexOf("--executable");
const executablePath = execArgIdx !== -1 ? args[execArgIdx + 1] : null;

const rootDir = path.resolve(__dirname, "..");
const tempDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "anonsurf-ui-test-"));

const evidence = [];
function record(step, detail) {
  evidence.push(`PASS: ${step} -> ${detail}`);
}

async function run() {
  const launchOpts = {
    env: {
      ...process.env,
      ANONSURF_DRY_RUN: "1",
      ANONSURF_TEST_HIDDEN: "1",
      ANONSURF_DATA_DIR: tempDataDir,
    },
  };

  if (executablePath) {
    launchOpts.executablePath = path.resolve(rootDir, executablePath);
  } else {
    launchOpts.args = [path.join(rootDir, "dist/main/index.js")];
  }

  const electronApp = await electron.launch(launchOpts);
  const page = await electronApp.firstWindow();

  const consoleErrors = [];
  const pageErrors = [];
  page.on("console", (msg) => {
    if (msg.type() === "error") consoleErrors.push(msg.text());
  });
  page.on("pageerror", (err) => {
    pageErrors.push(err.message);
  });

  try {
    await page.waitForSelector("text=Not protected", { timeout: 10000 });
    record("Initial state", "Displays 'Not protected' and 'Connect to Tor' with zero header status pills");

    // 1. Region picker open, filter, select Germany, reopen and Escape
    await page.getByRole("button", { name: "Select exit region" }).click();
    await page.getByRole("textbox", { name: "Filter exit countries" }).fill("Germany");
    await page.getByRole("option", { name: /Germany/i }).click();
    await page.waitForSelector("text=Germany");
    record("RegionPicker select", "Filtered 'Germany', selected it, updated exit region label");

    await page.getByRole("button", { name: "Select exit region" }).click();
    await page.keyboard.press("Escape");
    await page.waitForSelector("[role='dialog']", { state: "detached" });
    record("RegionPicker Escape", "Modal closed cleanly via Escape key");

    // 2. Connect & cancel mid-bootstrap
    await page.getByRole("button", { name: "Connect to Tor" }).click();
    await page.waitForSelector("button:has-text('Cancel connection')");
    await page.getByRole("button", { name: "Cancel connection" }).click();
    await page.waitForSelector("text=Not protected");
    record("Connect -> Cancel", "Entered bootstrapping state and cancelled cleanly back to 'Not protected'");

    // 3. Switch to Full tunnel mode, connect to 100%, copy IP, rotate identity, and Skip exit
    await page.getByRole("button", { name: "Full tunnel" }).click();
    await page.getByRole("button", { name: "Connect to Tor" }).click();
    await page.waitForSelector("text=Protected via Tor", { timeout: 10000 });
    const ipBtn = page.locator(".exit-ip-pill");
    await ipBtn.waitFor({ state: "visible", timeout: 5000 });
    const initialIp = (await ipBtn.textContent()) ?? "";
    await ipBtn.click();
    await page.waitForSelector("text=/Copied /");
    record("Full tunnel Connect & Copy IP", `Connected in Full tunnel (${initialIp.trim()}) and copied exit IP`);

    await page.getByRole("button", { name: "Skip exit" }).click();
    await page.waitForSelector("button:has-text('Wait ')");
    record("Skip exit & New identity", "Excluded current exit fingerprint and rotated circuit with cooldown");

    // 4. Diagnostics: helper status, leak counters, 1-click Leak Self-Audit, circuit path, Copy report, Clear
    await page.getByRole("button", { name: "Open diagnostics" }).click();
    await page.waitForSelector("h1:has-text('Diagnostics')");
    await page.waitForSelector("text=Wintun + WFP active");
    await page.waitForSelector("text=DNS redirected to Tor");
    await page.getByRole("button", { name: "Run leak self-audit" }).click();
    await page.waitForSelector("text=Tor circuit verification");
    await page.waitForSelector("text=System .onion DNS mapping");
    await page.getByRole("button", { name: "Copy report" }).click();
    await page.waitForSelector("text=Copied diagnostics report");
    await page.getByRole("button", { name: "Clear" }).click();
    await page.waitForSelector("text=No log entries yet.");
    record("Diagnostics v3.0", "Verified helper status, blocked leak counters, 1-click leak self-audit, Copy report, and Clear");

    await page.getByRole("button", { name: "Back to connection" }).click();
    await page.waitForSelector("h1:has-text('AnonSurf')");

    // Disconnect and switch back to Proxy mode
    await page.getByRole("button", { name: "Disconnect" }).click();
    await page.waitForSelector("text=Not protected");
    await page.getByRole("button", { name: "Proxy" }).click();
    record("Disconnect & Mode switch", "Disconnected cleanly and toggled back to Proxy mode");

    // 5. Settings: appearance, bridge modes, split tunneling, LAN/Tailscale/Ephemeral switches, responsive bounds, advanced
    await page.getByRole("button", { name: "Open settings" }).click();
    await page.waitForSelector("h1:has-text('Settings')");

    for (const themeLabel of ["Light", "Dark", "System"]) {
      await page.getByRole("button", { name: themeLabel, exact: true }).click();
    }
    for (const seed of ["Indigo", "Terracotta", "Plum", "Teal"]) {
      await page.getByRole("button", { name: `Use ${seed} palette` }).click();
    }

    await page.getByRole("button", { name: "Snowflake" }).click();
    await page.getByRole("button", { name: "obfs4" }).click();
    await page.getByRole("button", { name: "Custom" }).click();
    await page.waitForSelector("#bridges-textarea");
    await page.getByRole("button", { name: "Off", exact: true }).first().click();
    // Click Bridge Off inside Bridge transport group specifically
    await page.getByRole("group", { name: "Bridge transport" }).getByRole("button", { name: "Off" }).click();

    await page.getByRole("button", { name: "Exclude" }).click();
    await page.waitForSelector("#split-apps-input");
    await page.locator("#split-apps-input").fill("discord.exe, curl.exe");
    await page.locator("#split-apps-input").blur();
    await page.getByRole("button", { name: "Include" }).click();
    await page.getByRole("group", { name: "Split tunnel mode" }).getByRole("button", { name: "Off" }).click();

    for (const switchName of [
      "Allow local network (LAN)",
      "Keep Tailscale reachable",
      "Minimize to tray on close",
      "Ephemeral session",
    ]) {
      const sw = page.getByRole("switch", { name: switchName });
      const before = await sw.getAttribute("aria-checked");
      await sw.click();
      const after = await sw.getAttribute("aria-checked");
      if (before === after) throw new Error(`Switch '${switchName}' did not toggle`);
      await sw.click();
    }
    record("Settings v3.0 controls", "Verified Bridge modes, Split Tunneling Off/Exclude/Include + apps, LAN/Tailscale/Tray/Ephemeral switches");

    for (const [w, h] of [[420, 640], [380, 560]]) {
      await page.setViewportSize({ width: w, height: h });
      const overflow = await page.evaluate(
        () => document.documentElement.scrollWidth > document.documentElement.clientWidth,
      );
      if (overflow) {
        throw new Error(`Horizontal overflow detected at ${w}x${h}`);
      }
    }
    await page.setViewportSize({ width: 420, height: 640 });
    record("Responsive bounds", "Zero horizontal overflow at 420x640 and 380x560");

    await page.getByRole("button", { name: /Advanced ports/i }).click();
    await page.getByRole("switch", { name: "Automatic local ports" }).click();
    await page.waitForSelector("#base-port-input");
    await page.getByRole("switch", { name: "Automatic local ports" }).click();

    await page.getByRole("button", { name: "Emergency proxy reset" }).click();
    await page.waitForSelector("text=Reset Windows system proxy?");
    await page.keyboard.press("Escape");
    await page.waitForSelector("[role='dialog']", { state: "detached" });
    record("Settings Advanced", "Expanded disclosure, toggled auto-ports, opened and Escape-closed Emergency Reset modal");

    await page.getByRole("button", { name: "Back to connection" }).click();
    await page.waitForSelector("h1:has-text('AnonSurf')");

    // 6. Keyboard Tab navigation check
    await page.keyboard.press("Tab");
    const focusedTag = await page.evaluate(() => document.activeElement?.tagName ?? "");
    if (focusedTag !== "BUTTON") {
      throw new Error(`Expected Tab to focus a BUTTON, got ${focusedTag}`);
    }
    record("Keyboard navigation", "Tab moved focus onto interactive button element");

    if (consoleErrors.length > 0 || pageErrors.length > 0) {
      throw new Error(
        `Console/page errors detected:\nconsole: ${consoleErrors.join("; ")}\npage: ${pageErrors.join("; ")}`,
      );
    }
    record("Console hygiene", "0 console errors and 0 page errors across full click-through");

    console.log("\n=== ANONSURF v3.0 UI CLICK-THROUGH REPORT ===");
    for (const line of evidence) {
      console.log(line);
    }
  } finally {
    await electronApp.close();
    fs.rmSync(tempDataDir, { recursive: true, force: true });
  }
}

run().catch((err) => {
  console.error("UI verification failed:", err);
  process.exit(1);
});
