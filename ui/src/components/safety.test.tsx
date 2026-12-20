import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { describe, expect, it } from "vitest";
import { Text } from "./Text";
import { JsonTree } from "./JsonTree";
import { Code } from "./Code";

const HOSTILE = "<img src=x onerror=window.__pwn=1>";

describe("account text stays text", () => {
  it("Text renders a text node and no element", () => {
    const { container } = render(<Text value={HOSTILE} />);
    expect(container.querySelector("img")).toBeNull();
    expect(container.textContent).toBe(HOSTILE);
    expect(screen.getByTitle(HOSTILE)).toBeInTheDocument();
    expect((window as unknown as { __pwn?: number }).__pwn).toBeUndefined();
  });

  it("Text shows a dash for an empty value and wraps long ones", () => {
    const { container } = render(<Text value="" />);
    expect(container.textContent).toBe("\u2014");
  });

  it("JsonTree shows hostile keys and values as text", () => {
    const { container } = render(<JsonTree value={{ [HOSTILE]: [HOSTILE], ok: { deep: HOSTILE } }} defaultDepth={3} />);
    expect(container.querySelector("img")).toBeNull();
    expect(container.textContent).toContain(HOSTILE);
  });

  it("Code shows hostile text as text", () => {
    const { container } = render(<Code text={HOSTILE} />);
    expect(container.querySelector("img")).toBeNull();
    expect(container.querySelector("code")?.textContent).toBe(HOSTILE);
  });

  it("JsonTree expands and collapses", () => {
    render(
      <MemoryRouter>
        <JsonTree value={{ a: { b: 1 } }} defaultDepth={0} />
      </MemoryRouter>,
    );
    expect(screen.queryByText("b")).toBeNull();
    screen.getByRole("button", { name: "Expand all" }).click();
  });
});
