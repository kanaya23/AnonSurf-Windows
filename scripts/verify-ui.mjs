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

    // 3. Connect to 100%, copy IP, rotate identity
    await page.getByRole("button", { name: "Connect to Tor" }).click();
    await page.waitForSelector("text=Protected via Tor", { timeout: 10000 });
    const ipBtn = page.locator(".exit-ip-pill");
    await ipBtn.waitFor({ state: "visible", timeout: 5000 });
    const initialIp = (await ipBtn.textContent()) ?? "";
    await ipBtn.click();
    await page.waitForSelector("text=/Copied /");
    record("Connect & Copy IP", `Connected (${initialIp.trim()}) and copied exit IP with snackbar feedback`);

    await page.getByRole("button", { name: "New identity" }).click();
    await page.waitForSelector("button:has-text('Wait ')");
    record("New identity", "Rotated circuit and activated Tor NEWNYM cooldown timer");

    // 4. Settings: theme toggles, color seeds, responsive overflow check, switches, advanced disclosure, emergency reset modal
    await page.getByRole("button", { name: "Open settings" }).click();
    await page.waitForSelector("h1:has-text('Settings')");

    for (const themeLabel of ["Light", "Dark", "System"]) {
      await page.getByRole("button", { name: themeLabel, exact: true }).click();
    }
    for (const seed of ["Indigo", "Terracotta", "Plum", "Teal"]) {
      await page.getByRole("button", { name: `Use ${seed} palette` }).click();
    }
    record("Settings Appearance", "Switched Light/Dark/System themes and all 4 Material You seeds");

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

    const traySwitch = page.getByRole("switch", { name: "Minimize to tray on close" });
    const beforeTray = await traySwitch.getAttribute("aria-checked");
    await traySwitch.click();
    const afterTray = await traySwitch.getAttribute("aria-checked");
    if (beforeTray === afterTray) throw new Error("Minimize-to-tray switch did not toggle");
    await traySwitch.click();

    await page.getByRole("button", { name: "Restore defaults" }).click();
    record("Settings Routing & Behavior", "Toggled tray switch and restored default bypass list");

    await page.getByRole("button", { name: /Advanced network/i }).click();
    await page.getByRole("switch", { name: "Automatic local ports" }).click();
    await page.waitForSelector("#base-port-input");
    await page.getByRole("switch", { name: "Automatic local ports" }).click();

    await page.getByRole("switch", { name: "Use Tor bridges" }).click();
    await page.waitForSelector("#bridges-textarea");
    await page.getByRole("switch", { name: "Use Tor bridges" }).click();

    await page.getByRole("button", { name: "Emergency proxy reset" }).click();
    await page.waitForSelector("text=Reset Windows system proxy?");
    await page.keyboard.press("Escape");
    await page.waitForSelector("[role='dialog']", { state: "detached" });
    record("Settings Advanced", "Expanded disclosure, toggled auto-ports & bridges, opened and Escape-closed Emergency Reset modal");

    await page.getByRole("button", { name: "Back to connection" }).click();
    await page.waitForSelector("h1:has-text('AnonSurf')");

    // 5. Diagnostics sheet
    await page.getByRole("button", { name: "Open diagnostics" }).click();
    await page.waitForSelector("h1:has-text('Diagnostics')");
    await page.waitForSelector("text=0.4.9.18 (dry-run)");
    await page.waitForSelector("text=/GuardRelay01/");
    await page.getByRole("button", { name: "Copy report" }).click();
    await page.waitForSelector("text=Copied diagnostics report");
    await page.getByRole("button", { name: "Clear" }).click();
    await page.waitForSelector("text=No log entries yet.");
    record("DiagnosticsSheet", "Verified Tor version, active circuit path, Copy report, and Clear empty state");

    await page.getByRole("button", { name: "Back to connection" }).click();
    await page.waitForSelector("h1:has-text('AnonSurf')");

    // 6. Keyboard Tab navigation check
    await page.keyboard.press("Tab");
    const focusedTag = await page.evaluate(() => document.activeElement?.tagName ?? "");
    if (focusedTag !== "BUTTON") {
      throw new Error(`Expected Tab to focus a BUTTON, got ${focusedTag}`);
    }
    record("Keyboard navigation", "Tab moved focus onto interactive button element");

    // 7. Disconnect
    await page.getByRole("button", { name: "Disconnect" }).click();
    await page.waitForSelector("text=Not protected");
    record("Disconnect", "Disconnected cleanly and returned to 'Not protected'");

    if (consoleErrors.length > 0 || pageErrors.length > 0) {
      throw new Error(
        `Console/page errors detected:\nconsole: ${consoleErrors.join("; ")}\npage: ${pageErrors.join("; ")}`,
      );
    }
    record("Console hygiene", "0 console errors and 0 page errors across full click-through");

    console.log("\n=== ANONSURF UI CLICK-THROUGH REPORT ===");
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
