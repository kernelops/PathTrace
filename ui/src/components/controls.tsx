import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import { Icon, type IconName } from "./Icon";

export interface TabSpec {
  id: string;
  label: string;
  count?: number | string;
}

/** An accessible tab strip. The page decides what each tab shows. */
export function Tabs({
  tabs,
  value,
  onChange,
  label,
}: {
  tabs: TabSpec[];
  value: string;
  onChange: (id: string) => void;
  label: string;
}) {
  const base = useId();
  const move = (event: React.KeyboardEvent, index: number) => {
    const last = tabs.length - 1;
    const target =
      event.key === "ArrowRight" ? (index === last ? 0 : index + 1) : event.key === "ArrowLeft" ? (index === 0 ? last : index - 1) : null;
    if (target === null) return;
    event.preventDefault();
    const next = tabs[target];
    if (next) {
      onChange(next.id);
      document.getElementById(`${base}-${next.id}`)?.focus();
    }
  };
  return (
    <div className="tabs" role="tablist" aria-label={label}>
      {tabs.map((tab, index) => (
        <button
          key={tab.id}
          id={`${base}-${tab.id}`}
          type="button"
          role="tab"
          aria-selected={tab.id === value}
          tabIndex={tab.id === value ? 0 : -1}
          className={`tab${tab.id === value ? " tab-active" : ""}`}
          onClick={() => onChange(tab.id)}
          onKeyDown={(event) => move(event, index)}
          data-tab={tab.id}
        >
          {tab.label}
          {tab.count !== undefined && <span className="tab-count">{tab.count}</span>}
        </button>
      ))}
    </div>
  );
}

export interface LegendItem {
  id: string;
  label: string;
  /** A CSS colour, normally var(--chart-N) or var(--sev-high). */
  color: string;
  count?: number | string;
}

/** Colour key for a chart. With `onToggle` each entry shows or hides its series. */
export function Legend({
  items,
  hidden,
  onToggle,
}: {
  items: LegendItem[];
  hidden?: ReadonlySet<string>;
  onToggle?: (id: string) => void;
}) {
  return (
    <ul className="legend" aria-label="Legend">
      {items.map((item) => {
        const off = hidden?.has(item.id) ?? false;
        const body = (
          <>
            <span className="swatch" style={{ background: item.color }} aria-hidden="true" />
            <span className="legend-label">{item.label}</span>
            {item.count !== undefined && <span className="legend-count">{item.count}</span>}
          </>
        );
        return (
          <li key={item.id} className={off ? "legend-off" : ""} data-legend={item.id}>
            {onToggle ? (
              <button type="button" className="legend-btn" aria-pressed={!off} onClick={() => onToggle(item.id)}>
                {body}
              </button>
            ) : (
              <span className="legend-btn">{body}</span>
            )}
          </li>
        );
      })}
    </ul>
  );
}

/** A button that opens a small panel under it. Esc and a click outside close it. */
export function Menu({
  label,
  icon,
  children,
  align = "left",
}: {
  label: string;
  icon?: IconName;
  children: ReactNode;
  align?: "left" | "right";
}) {
  const [open, setOpen] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const onDown = (event: MouseEvent) => {
      if (root.current && !root.current.contains(event.target as Node)) setOpen(false);
    };
    const onKey = (event: KeyboardEvent) => event.key === "Escape" && setOpen(false);
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);
  return (
    <div className="menu" ref={root}>
      <button type="button" className="btn" aria-expanded={open} aria-haspopup="true" onClick={() => setOpen(!open)}>
        {icon && <Icon name={icon} size={16} />}
        {label}
        <Icon name="chevronDown" size={14} />
      </button>
      {open && (
        <div
          className={`menu-panel menu-${align}`}
          onClick={(event) => {
            if ((event.target as HTMLElement).closest(".menu-item")) setOpen(false);
          }}
        >
          {children}
        </div>
      )}
    </div>
  );
}

export function SearchBox({
  value,
  onChange,
  label,
  placeholder = "Search",
}: {
  value: string;
  onChange: (value: string) => void;
  label: string;
  placeholder?: string;
}) {
  return (
    <label className="search-box">
      <Icon name="search" size={16} />
      <span className="sr-only">{label}</span>
      <input
        type="search"
        value={value}
        placeholder={placeholder}
        aria-label={label}
        onChange={(event) => onChange(event.target.value)}
      />
    </label>
  );
}

export function SelectFilter({
  label,
  value,
  options,
  onChange,
  allLabel = "All",
}: {
  label: string;
  value: string;
  options: { value: string; label?: string; count?: number }[];
  onChange: (value: string) => void;
  allLabel?: string;
}) {
  return (
    <label className="select-filter">
      <span>{label}</span>
      <select value={value} onChange={(event) => onChange(event.target.value)} aria-label={label}>
        <option value="">{allLabel}</option>
        {options.map((option) => (
          <option key={option.value} value={option.value}>
            {option.label ?? option.value}
            {option.count !== undefined ? ` (${option.count})` : ""}
          </option>
        ))}
      </select>
    </label>
  );
}

/** Toggle buttons for a small set of values, such as the four severities. */
export function ToggleChips({
  label,
  options,
  selected,
  onToggle,
}: {
  label: string;
  options: { value: string; label?: string; count?: number; color?: string }[];
  selected: ReadonlySet<string>;
  onToggle: (value: string) => void;
}) {
  return (
    <div className="toggle-chips" role="group" aria-label={label}>
      <span className="toggle-label">{label}</span>
      {options.map((option) => (
        <button
          key={option.value}
          type="button"
          className={`toggle-chip${selected.has(option.value) ? " toggle-on" : ""}`}
          aria-pressed={selected.has(option.value)}
          onClick={() => onToggle(option.value)}
          data-chip={option.value}
        >
          {option.color && <span className="swatch" style={{ background: option.color }} aria-hidden="true" />}
          {option.label ?? option.value}
          {option.count !== undefined && <span className="tab-count">{option.count}</span>}
        </button>
      ))}
    </div>
  );
}
