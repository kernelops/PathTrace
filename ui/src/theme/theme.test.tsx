import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { ThemeProvider } from "./ThemeProvider";
import { ThemeToggle } from "./ThemeToggle";

function mount() {
  return render(
    <ThemeProvider>
      <ThemeToggle />
    </ThemeProvider>,
  );
}

describe("theme", () => {
  it("starts light when the system is light and sets data-theme", () => {
    mount();
    expect(document.documentElement.getAttribute("data-theme")).toBe("light");
  });

  it("follows the system when nothing is stored", () => {
    window.matchMedia = ((query: string) => ({
      matches: query.includes("dark"),
      media: query,
      addEventListener: () => undefined,
      removeEventListener: () => undefined,
    })) as unknown as typeof window.matchMedia;
    mount();
    expect(document.documentElement.getAttribute("data-theme")).toBe("dark");
  });

  it("toggles, stores the choice and reads it back after a remount", () => {
    const first = mount();
    fireEvent.click(screen.getByTestId("theme-toggle"));
    expect(document.documentElement.getAttribute("data-theme")).toBe("dark");
    expect(window.localStorage.getItem("pathtrace.theme")).toBe("dark");
    first.unmount();
    mount();
    expect(document.documentElement.getAttribute("data-theme")).toBe("dark");
    fireEvent.click(screen.getByTestId("theme-toggle"));
    expect(document.documentElement.getAttribute("data-theme")).toBe("light");
    expect(window.localStorage.getItem("pathtrace.theme")).toBe("light");
  });
});
