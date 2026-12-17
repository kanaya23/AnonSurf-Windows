import fs from "node:fs";
import path from "node:path";
import { AppSettings } from "../../shared/types";
import {
  coerceSettings,
  DEFAULT_SETTINGS,
  validateSettingsPatch,
} from "../../shared/validation";

export function writeJsonAtomic(filePath: string, data: unknown): void {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = `${filePath}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(data, null, 2), "utf8");
  fs.renameSync(tmpPath, filePath);
}

export class SettingsStore {
  private readonly filePath: string;
  private current: AppSettings;

  constructor(dataDir: string) {
    this.filePath = path.join(dataDir, "settings.json");
    this.current = this.loadFromDisk();
  }

  private loadFromDisk(): AppSettings {
    if (!fs.existsSync(this.filePath)) {
      return { ...DEFAULT_SETTINGS };
    }
    try {
      const raw = fs.readFileSync(this.filePath, "utf8");
      const parsed = JSON.parse(raw);
      return coerceSettings(parsed);
    } catch {
      return { ...DEFAULT_SETTINGS };
    }
  }

  get(): AppSettings {
    return { ...this.current, bridges: [...this.current.bridges] };
  }

  update(patch: Partial<AppSettings>): AppSettings {
    const validated = validateSettingsPatch(this.current, patch);
    this.current = validated;
    writeJsonAtomic(this.filePath, this.current);
    return this.get();
  }
}
