import { useMemo, useState } from "react";
import { Icon } from "./Icon";

type Json = unknown;

function isContainer(value: Json): value is Record<string, Json> | Json[] {
  return typeof value === "object" && value !== null;
}

function entries(value: Record<string, Json> | Json[]): [string, Json][] {
  return Array.isArray(value)
    ? value.map((item, index) => [String(index), item] as [string, Json])
    : Object.entries(value);
}

/** Every container's path, so "expand all" can open them. */
function containerPaths(value: Json, path: string, found: string[]): string[] {
  if (!isContainer(value)) return found;
  found.push(path);
  for (const [key, child] of entries(value)) containerPaths(child, `${path}/${key}`, found);
  return found;
}

function initiallyOpen(value: Json, path: string, depth: number, found: Set<string>): Set<string> {
  if (!isContainer(value) || depth < 0) return found;
  found.add(path);
  for (const [key, child] of entries(value)) initiallyOpen(child, `${path}/${key}`, depth - 1, found);
  return found;
}

function Primitive({ value }: { value: Json }) {
  if (value === null) return <span className="json-literal">null</span>;
  if (typeof value === "string") return <span className="json-string">&quot;{value}&quot;</span>;
  if (typeof value === "number") return <span className="json-number">{String(value)}</span>;
  if (typeof value === "boolean") return <span className="json-literal">{String(value)}</span>;
  return <span className="json-literal">{String(value)}</span>;
}

interface NodeProps {
  name: string | null;
  value: Json;
  path: string;
  open: Set<string>;
  toggle: (path: string) => void;
}

function Node({ name, value, path, open, toggle }: NodeProps) {
  const key = name !== null && <span className="json-key">{name}</span>;
  if (!isContainer(value)) {
    return (
      <li className="json-row">
        {key}
        {key && <span className="json-colon">: </span>}
        <Primitive value={value} />
      </li>
    );
  }
  const list = entries(value);
  const isOpen = open.has(path);
  const brackets = Array.isArray(value) ? ["[", "]"] : ["{", "}"];
  return (
    <li className="json-row json-container">
      <button
        type="button"
        className="json-toggle"
        aria-expanded={isOpen}
        onClick={() => toggle(path)}
        title={isOpen ? "Collapse" : "Expand"}
      >
        <Icon name={isOpen ? "chevronDown" : "chevronRight"} size={12} />
        {key}
        {key && <span className="json-colon">: </span>}
        <span className="json-bracket">
          {brackets[0]}
          {!isOpen && (
            <span className="json-summary">
              {" "}
              {list.length} {Array.isArray(value) ? (list.length === 1 ? "item" : "items") : list.length === 1 ? "key" : "keys"}{" "}
            </span>
          )}
          {!isOpen && brackets[1]}
        </span>
      </button>
      {isOpen && (
        <>
          <ul className="json-children">
            {list.length === 0 && <li className="json-row json-empty">empty</li>}
            {list.map(([childKey, child]) => (
              <Node
                key={childKey}
                name={childKey}
                value={child}
                path={`${path}/${childKey}`}
                open={open}
                toggle={toggle}
              />
            ))}
          </ul>
          <span className="json-bracket json-close">{brackets[1]}</span>
        </>
      )}
    </li>
  );
}

/** A collapsible view of any JSON value. Keys and values are text nodes, so account text cannot become markup. */
export function JsonTree({ value, defaultDepth = 1 }: { value: Json; defaultDepth?: number }) {
  const [open, setOpen] = useState<Set<string>>(() => initiallyOpen(value, "$", defaultDepth, new Set()));
  const all = useMemo(() => containerPaths(value, "$", []), [value]);
  const toggle = (path: string) =>
    setOpen((previous) => {
      const next = new Set(previous);
      if (next.has(path)) next.delete(path);
      else next.add(path);
      return next;
    });
  return (
    <div className="json-tree" data-json-tree="true">
      <div className="json-tools">
        <button type="button" className="btn btn-small" onClick={() => setOpen(new Set(all))}>
          Expand all
        </button>
        <button type="button" className="btn btn-small" onClick={() => setOpen(new Set())}>
          Collapse all
        </button>
      </div>
      <ul className="json-root">
        <Node name={null} value={value} path="$" open={open} toggle={toggle} />
      </ul>
    </div>
  );
}
