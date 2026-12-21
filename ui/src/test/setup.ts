import "@testing-library/jest-dom/vitest";
import { cleanup } from "@testing-library/react";
import { afterEach, beforeEach } from "vitest";
import { clearApiCache } from "../api/hooks";

// jsdom has no layout engine and no matchMedia, ResizeObserver or scrollIntoView.
class FakeResizeObserver {
  observe(): void {}
  unobserve(): void {}
  disconnect(): void {}
}
globalThis.ResizeObserver = FakeResizeObserver as unknown as typeof ResizeObserver;
// React Flow reads the viewport's transform with DOMMatrixReadOnly.
class FakeDOMMatrix {
  m22 = 1;
}
globalThis.DOMMatrixReadOnly = FakeDOMMatrix as unknown as typeof DOMMatrixReadOnly;

beforeEach(() => {
  window.matchMedia = ((query: string) => ({
    matches: false,
    media: query,
    onchange: null,
    addEventListener: () => undefined,
    removeEventListener: () => undefined,
    addListener: () => undefined,
    removeListener: () => undefined,
    dispatchEvent: () => false,
  })) as typeof window.matchMedia;
  window.localStorage.clear();
  document.documentElement.removeAttribute("data-theme");
  clearApiCache();
});

afterEach(() => {
  cleanup();
});
