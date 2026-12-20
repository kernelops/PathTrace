import { describe, expect, it } from "vitest";
import { csvCell, toCsv } from "./csv";

describe("csv", () => {
  it.each(["=cmd|' /C calc'!A0", "+1+1", "-2+3", "@SUM(A1)", "\tcmd", "\rcmd"])("prefixes %j with a quote", (cell) => {
    expect(csvCell(cell).replace(/^"/, "")).toMatch(/^'/);
  });

  it("leaves ordinary text alone and quotes what needs it", () => {
    expect(csvCell("plain")).toBe("plain");
    expect(csvCell("a,b")).toBe('"a,b"');
    expect(csvCell('say "hi"')).toBe('"say ""hi"""');
    expect(csvCell(3.5)).toBe("3.5");
    expect(csvCell(null)).toBe("");
  });

  it("escapes a formula that also holds a comma", () => {
    expect(csvCell("=A1,B1")).toBe(`"'=A1,B1"`);
  });

  it("writes a header and CRLF rows", () => {
    expect(toCsv(["a", "b"], [["=cmd", 2]])).toBe("a,b\r\n'=cmd,2\r\n");
  });
});
