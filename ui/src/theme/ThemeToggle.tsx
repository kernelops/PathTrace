import { Icon, type IconName } from "../components/Icon";
import { useTheme, type ThemePreference } from "./ThemeProvider";
const OPTIONS: { value: ThemePreference; label: string; icon: IconName; help: string }[] = [
  { value: "light", label: "Light", icon: "sun", help: "Always use the light theme" },
  { value: "dark", label: "Dark", icon: "moon", help: "Always use the dark theme" },
  { value: "system", label: "System", icon: "monitor", help: "Follow the operating system's colour scheme, and change with it" },
];
/** Light, Dark or System: one radio group in the top bar. The choice is stored and survives a reload. */
export function ThemeToggle() {
  const { theme, preference, setPreference } = useTheme();
  return (
    <div
      className="theme-switch"
      role="radiogroup"
      aria-label="Colour theme"
      data-testid="theme-toggle"
      data-theme-now={theme}
      data-theme-preference={preference}
    >
      {OPTIONS.map((option) => (
        <label key={option.value} className="theme-option" title={option.help}>
          <input
            type="radio"
            name="pathtrace-theme"
            value={option.value}
            checked={preference === option.value}
            onChange={() => setPreference(option.value)}
            data-theme-choice={option.value}
            aria-label={option.label}
          />
          <Icon name={option.icon} size={16} />
          <span>{option.label}</span>
        </label>
      ))}
    </div>
  );
}
