import { asText, dash } from "../lib/format";

interface TextProps {
  value: unknown;
  mono?: boolean;
  /** Shown when the value is empty. */
  empty?: string;
  className?: string;
}

/**
 * Account text on the page. It renders `{value}` as a React text node and nothing else, so markup in a
 * resource name, a run detail or an actor stays visible text. Long values wrap; the full text is in `title`.
 */
export function Text({ value, mono = false, empty = dash, className }: TextProps) {
  const text = asText(value);
  const classes = ["text", mono ? "mono" : "", text === "" ? "text-empty" : "", className ?? ""]
    .filter(Boolean)
    .join(" ");
  return (
    <span className={classes} title={text === "" ? undefined : text}>
      {text === "" ? empty : text}
    </span>
  );
}
