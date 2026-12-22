import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
/** The theme the page is drawn in. */
export type Theme = "light" | "dark";
/** What the user chose: a theme, or "system", which follows the operating system's colour scheme. */
export type ThemePreference = Theme | "system";
export const THEME_KEY = "pathtrace.theme";
interface ThemeValue {
  /** The theme in use now: the choice, or the system's scheme when the choice is "system". */
  theme: Theme;
  preference: ThemePreference;
  setPreference: (preference: ThemePreference) => void;
}
const ThemeContext = createContext<ThemeValue | null>(null);
function systemTheme(): Theme {
  return typeof window.matchMedia === "function" && window.matchMedia("(prefers-color-scheme: dark)").matches
    ? "dark"
    : "light";
}
/** The stored choice. Nothing stored (a first visit) means "system". */
function storedPreference(): ThemePreference {
  try {
    const value = window.localStorage.getItem(THEME_KEY);
    return value === "light" || value === "dark" || value === "system" ? value : "system";
  } catch {
    return "system";
  }
}
function apply(theme: Theme): void {
  document.documentElement.setAttribute("data-theme", theme);
  document.documentElement.style.colorScheme = theme;
}
export function ThemeProvider({ children }: { children: ReactNode }) {
  const [preference, setChoice] = useState<ThemePreference>(storedPreference);
  const [system, setSystem] = useState<Theme>(systemTheme);
  const theme: Theme = preference === "system" ? system : preference;
  useEffect(() => apply(theme), [theme]);
  // The system's scheme is followed live: it can change while the page is open (sunset, a switch in settings).
  useEffect(() => {
    if (typeof window.matchMedia !== "function") return;
    const query = window.matchMedia("(prefers-color-scheme: dark)");
    const onChange = () => setSystem(query.matches ? "dark" : "light");
    onChange();
    query.addEventListener("change", onChange);
    return () => query.removeEventListener("change", onChange);
  }, []);
  const setPreference = useCallback((next: ThemePreference) => {
    setChoice(next);
    try {
      window.localStorage.setItem(THEME_KEY, next);
    } catch {
      // storage is blocked: the choice lasts until the page closes
    }
  }, []);
  const value = useMemo(() => ({ theme, preference, setPreference }), [theme, preference, setPreference]);
  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
}
export function useTheme(): ThemeValue {
  const value = useContext(ThemeContext);
  if (!value) throw new Error("useTheme needs a ThemeProvider");
  return value;
}
