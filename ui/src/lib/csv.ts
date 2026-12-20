import { asText } from "./format";

/** A cell that starts with one of these is read as a formula by a spreadsheet. */
const FORMULA_START = /^[=+\-@\t\r]/;

/** Escape one field: prefix a formula start with ', then quote when it holds a comma, quote or line break. */
export function csvCell(value: unknown): string {
  let text = asText(value);
  if (FORMULA_START.test(text)) text = `'${text}`;
  if (/[",\n\r]/.test(text)) text = `"${text.replace(/"/g, '""')}"`;
  return text;
}

export function toCsv(header: string[], rows: unknown[][]): string {
  const lines = [header, ...rows].map((row) => row.map(csvCell).join(","));
  return `${lines.join("\r\n")}\r\n`;
}

/** Offer text as a file download. A blob and a link: nothing is sent anywhere. */
export function downloadText(filename: string, text: string, mime: string): void {
  const url = URL.createObjectURL(new Blob([text], { type: mime }));
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}
