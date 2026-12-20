import { useState } from "react";
import { Icon } from "./Icon";

/** A block of text in a monospace box with a copy button. The text is a text node, never markup. */
export function Code({ text, label = "Copy" }: { text: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  const copy = () => {
    void navigator.clipboard
      ?.writeText(text)
      .then(() => {
        setCopied(true);
        window.setTimeout(() => setCopied(false), 1500);
      })
      .catch(() => undefined);
  };
  return (
    <div className="code">
      <button type="button" className="btn btn-small code-copy" onClick={copy}>
        <Icon name="copy" size={14} />
        {copied ? "Copied" : label}
      </button>
      <pre>
        <code>{text}</code>
      </pre>
    </div>
  );
}
