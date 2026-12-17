import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";

function hexToRgb(hex: string): [number, number, number] {
  const clean = hex.replace("#", "");
  return [
    parseInt(clean.slice(0, 2), 16),
    parseInt(clean.slice(2, 4), 16),
    parseInt(clean.slice(4, 6), 16),
  ];
}

function relativeLuminance([r, g, b]: [number, number, number]): number {
  const toLin = (c: number) => {
    const s = c / 255;
    return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
  };
  return 0.2126 * toLin(r) + 0.7152 * toLin(g) + 0.0722 * toLin(b);
}

function contrastRatio(hexA: string, hexB: string): number {
  const l1 = relativeLuminance(hexToRgb(hexA));
  const l2 = relativeLuminance(hexToRgb(hexB));
  const bright = Math.max(l1, l2);
  const dark = Math.min(l1, l2);
  return (bright + 0.05) / (dark + 0.05);
}

function parseThemeBlocks(css: string): Record<string, Record<string, string>> {
  const result: Record<string, Record<string, string>> = {};
  const blockRe =
    /:root\[data-theme="(light|dark)"\]\[data-seed="(teal|indigo|terracotta|plum)"\][^{]*\{([\s\S]*?)\}/g;
  let match: RegExpExecArray | null;
  while ((match = blockRe.exec(css)) !== null) {
    const key = `${match[1]}-${match[2]}`;
    const vars: Record<string, string> = {};
    const varRe = /(--md-[a-z-]+):\s*(#[0-9a-fA-F]{6})\s*;/g;
    let vm: RegExpExecArray | null;
    while ((vm = varRe.exec(match[3])) !== null) {
      vars[vm[1]] = vm[2];
    }
    result[key] = vars;
  }
  return result;
}

describe("Material You WCAG AA Contrast Verification", () => {
  const css = fs.readFileSync(
    path.resolve(__dirname, "../src/renderer/styles/tokens.css"),
    "utf8",
  );
  const blocks = parseThemeBlocks(css);
  const expectedThemes = [
    "light-teal",
    "dark-teal",
    "light-indigo",
    "dark-indigo",
    "light-terracotta",
    "dark-terracotta",
    "light-plum",
    "dark-plum",
  ];

  it("defines all 8 theme x seed combinations and passes >= 4.5:1 normal text contrast", () => {
    for (const key of expectedThemes) {
      const vars = blocks[key];
      expect(vars, `Missing CSS token block for ${key}`).toBeDefined();

      const normalPairs: Array<[string, string]> = [
        ["--md-on-surface", "--md-surface"],
        ["--md-on-surface", "--md-surface-container-low"],
        ["--md-on-surface", "--md-surface-container"],
        ["--md-on-surface", "--md-surface-container-high"],
        ["--md-on-surface-variant", "--md-surface"],
        ["--md-on-surface-variant", "--md-surface-container-low"],
        ["--md-primary", "--md-surface"],
        ["--md-on-primary", "--md-primary"],
        ["--md-on-primary-container", "--md-primary-container"],
        ["--md-on-secondary-container", "--md-secondary-container"],
        ["--md-on-error", "--md-error"],
        ["--md-on-error-container", "--md-error-container"],
        ["--md-inverse-on-surface", "--md-inverse-surface"],
      ];

      for (const [fg, bg] of normalPairs) {
        const ratio = contrastRatio(vars[fg], vars[bg]);
        expect(
          ratio,
          `${key}: ${fg} (${vars[fg]}) on ${bg} (${vars[bg]}) contrast ${ratio.toFixed(2)} < 4.5`,
        ).toBeGreaterThanOrEqual(4.5);
      }

      // Outline UI boundary contrast >= 3.0:1 against surface
      const outlineRatio = contrastRatio(vars["--md-outline"], vars["--md-surface"]);
      expect(
        outlineRatio,
        `${key}: --md-outline contrast ${outlineRatio.toFixed(2)} < 3.0`,
      ).toBeGreaterThanOrEqual(3.0);
    }
  });
});
