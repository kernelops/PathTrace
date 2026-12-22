import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import script from "../../public/theme-init.js?raw";
import { ThemeProvider } from "./ThemeProvider";
import { ThemeToggle } from "./ThemeToggle";

const attr = () => document.documentElement.getAttribute("data-theme");
const stored = () => window.localStorage.getItem("pathtrace.theme");
const choice = (value: string) => document.querySelector(`[data-theme-choice="${value}"]`) as HTMLInputElement;

/** A prefers-color-scheme that the test can change, and that calls the listeners the page registered. */
function operatingSystem(initial: "light" | "dark") {
  let dark = initial === "dark";
  const listeners = new Set<() => void>();
  window.matchMedia = ((query: string) => ({
    get matches() {
      return query.includes("dark") ? dark : !dark;
    },
    media: query,
    addEventListener: (_type: string, fn: () => void) => listeners.add(fn),
    removeEventListener: (_type: string, fn: () => void) => listeners.delete(fn),
  })) as unknown as typeof window.matchMedia;
  return {
    set(next: "light" | "dark") {
      dark = next === "dark";
      act(() => listeners.forEach((fn) => fn()));
    },
    listeners: () => listeners.size,
  };
}
function mount() {
  return render(
    <ThemeProvider>
      <ThemeToggle />
    </ThemeProvider>,
  );
}

describe("theme", () => {
  beforeEach(() => {
    window.localStorage.clear();
    document.documentElement.removeAttribute("data-theme");
  });
  afterEach(() => cleanup());

  it("offers Light, Dark and System, and starts on System", () => {
    operatingSystem("light");
    mount();
    expect([...document.querySelectorAll("[data-theme-choice]")].map((el) => el.getAttribute("data-theme-choice"))).toEqual(["light", "dark", "system"]);
    expect(screen.getByRole("radiogroup", { name: "Colour theme" })).not.toBeNull();
    expect(choice("system").checked).toBe(true);
    expect(attr()).toBe("light");
    expect(stored()).toBeNull();
  });

  it("follows a dark system on the first visit", () => {
    operatingSystem("dark");
    mount();
    expect(attr()).toBe("dark");
    expect(choice("system").checked).toBe(true);
  });

  it("Light and Dark are fixed whatever the system says, and are stored", () => {
    const os = operatingSystem("dark");
    mount();
    fireEvent.click(choice("light"));
    expect(attr()).toBe("light");
    expect(stored()).toBe("light");
    os.set("light");
    os.set("dark");
    expect(attr()).toBe("light");
    fireEvent.click(choice("dark"));
    expect(attr()).toBe("dark");
    expect(stored()).toBe("dark");
    os.set("light");
    expect(attr()).toBe("dark");
  });

  it("System changes with the operating system while the page is open, in both directions", () => {
    const os = operatingSystem("light");
    mount();
    fireEvent.click(choice("light"));
    fireEvent.click(choice("system"));
    expect(stored()).toBe("system");
    expect(attr()).toBe("light");
    os.set("dark");
    expect(attr()).toBe("dark");
    expect(document.querySelector('[data-testid="theme-toggle"]')?.getAttribute("data-theme-now")).toBe("dark");
    expect(document.querySelector('[data-testid="theme-toggle"]')?.getAttribute("data-theme-preference")).toBe("system");
    os.set("light");
    expect(attr()).toBe("light");
    expect(document.documentElement.style.colorScheme).toBe("light");
  });

  it("remembers the choice, System included, after a remount", () => {
    const os = operatingSystem("light");
    const first = mount();
    fireEvent.click(choice("dark"));
    first.unmount();
    mount();
    expect(choice("dark").checked).toBe(true);
    expect(attr()).toBe("dark");
    fireEvent.click(choice("system"));
    cleanup();
    os.set("dark");
    mount();
    expect(choice("system").checked).toBe(true);
    expect(attr()).toBe("dark");
  });

  it("stops listening to the system when the page closes", () => {
    const os = operatingSystem("light");
    const view = mount();
    expect(os.listeners()).toBe(1);
    view.unmount();
    expect(os.listeners()).toBe(0);
  });

  it("reaches every option with the keyboard: they are radio inputs in one group", () => {
    operatingSystem("light");
    mount();
    const inputs = [...document.querySelectorAll<HTMLInputElement>('input[name="pathtrace-theme"]')];
    expect(inputs).toHaveLength(3);
    expect(inputs.every((input) => input.type === "radio" && input.getAttribute("aria-label"))).toBe(true);
  });
});

describe("theme-init.js (runs before the first paint)", () => {
  /** Runs the file the way the page does: as a script in the document. */
  const run = () => {
    const element = document.createElement("script");
    element.textContent = script;
    document.head.appendChild(element);
    element.remove();
  };
  beforeEach(() => {
    window.localStorage.clear();
    document.documentElement.removeAttribute("data-theme");
  });

  it("uses a stored light or dark, whatever the system is", () => {
    operatingSystem("dark");
    window.localStorage.setItem("pathtrace.theme", "light");
    run();
    expect(attr()).toBe("light");
    operatingSystem("light");
    window.localStorage.setItem("pathtrace.theme", "dark");
    run();
    expect(attr()).toBe("dark");
  });

  it("follows the system for a stored 'system', and when nothing is stored", () => {
    operatingSystem("dark");
    window.localStorage.setItem("pathtrace.theme", "system");
    run();
    expect(attr()).toBe("dark");
    operatingSystem("light");
    run();
    expect(attr()).toBe("light");
    window.localStorage.clear();
    operatingSystem("dark");
    run();
    expect(attr()).toBe("dark");
  });
});
