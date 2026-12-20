import { useId, useRef, useState, type ReactNode } from "react";

interface TipProps {
  /** What the tooltip says: text elements only. */
  content: ReactNode;
  children: ReactNode;
  className?: string;
}

/**
 * A tooltip that opens on hover and on keyboard focus. It is drawn with fixed positioning, so a table's
 * scroll box or a drawer cannot clip it. It exists in the page only while it is open.
 */
export function Tip({ content, children, className }: TipProps) {
  const id = useId();
  const anchor = useRef<HTMLSpanElement>(null);
  const [place, setPlace] = useState<{ left: number; top: number } | null>(null);

  const open = () => {
    const box = anchor.current?.getBoundingClientRect();
    if (!box) return;
    const width = 320;
    const left = Math.max(8, Math.min(box.left, window.innerWidth - width - 8));
    const below = box.bottom + 6;
    const top = below + 160 > window.innerHeight ? Math.max(8, box.top - 6 - 160) : below;
    setPlace({ left, top });
  };
  const close = () => setPlace(null);

  return (
    <span
      ref={anchor}
      className={`tip-anchor ${className ?? ""}`}
      onMouseEnter={open}
      onMouseLeave={close}
      onFocus={open}
      onBlur={close}
      onKeyDown={(event) => event.key === "Escape" && close()}
      aria-describedby={place ? id : undefined}
    >
      {children}
      {place && (
        <span id={id} role="tooltip" className="tip" style={{ left: place.left, top: place.top }}>
          {content}
        </span>
      )}
    </span>
  );
}
