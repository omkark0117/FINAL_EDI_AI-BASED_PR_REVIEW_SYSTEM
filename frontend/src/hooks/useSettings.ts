import { useEffect, useState } from "react";
import type { UserPreferences } from "../types/dashboard";

const STORAGE_KEY = "reflexiguard_ui_preferences_v1";

const DEFAULT_PREFS: UserPreferences = {
  theme: "dark",
  refreshIntervalSec: 30,
  defaultDepth: "auto",
  completionAlerts: true,
};

function loadPrefs(): UserPreferences {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return DEFAULT_PREFS;
    const parsed = JSON.parse(raw) as Partial<UserPreferences>;
    return {
      theme: parsed.theme === "light" ? "light" : "dark",
      refreshIntervalSec:
        parsed.refreshIntervalSec === 0 ||
        parsed.refreshIntervalSec === 15 ||
        parsed.refreshIntervalSec === 30 ||
        parsed.refreshIntervalSec === 60
          ? parsed.refreshIntervalSec
          : 30,
      defaultDepth:
        parsed.defaultDepth === "A1" ||
        parsed.defaultDepth === "A2" ||
        parsed.defaultDepth === "A3" ||
        parsed.defaultDepth === "auto"
          ? parsed.defaultDepth
          : "auto",
      completionAlerts:
        typeof parsed.completionAlerts === "boolean" ? parsed.completionAlerts : true,
    };
  } catch {
    return DEFAULT_PREFS;
  }
}

export function usePreferences() {
  const [prefs, setPrefs] = useState<UserPreferences>(() => loadPrefs());

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", prefs.theme);
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(prefs));
    } catch {
      // Ignore storage quota errors in restricted browser contexts
    }
  }, [prefs]);

  const updatePrefs = (patch: Partial<UserPreferences>) => {
    setPrefs((prev) => ({ ...prev, ...patch }));
  };

  return { prefs, updatePrefs };
}
