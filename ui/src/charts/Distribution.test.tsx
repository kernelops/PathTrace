import { render } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { Distribution, type DistGroup } from "./Distribution";

function group(key: string, values: number[]): DistGroup {
  return {
    key,
    label: key,
    color: "red",
    points: values.map((value, index) => ({ key: `${key}-${index}`, value, title: `run ${index}`, lines: [] })),
  };
}

function axis(container: HTMLElement): number[] {
  return [...container.querySelectorAll("[data-tick]")].map((node) => Number(node.getAttribute("data-tick")));
}

function dots(container: HTMLElement): number[] {
  return [...container.querySelectorAll(".dist-dot")].map((node) => Number(node.getAttribute("data-value")));
}

/** The shapes of the real data: regional runs take seconds and global (polled) runs take minutes. */
const SHAPES: Record<string, DistGroup[]> = {
  "wide, as on the live account (MTTD 0 s to 184 s)": [group("regional", [0.4, 1.1, 2.3, 3.5, 4, 9, 12, 1.9]), group("global", [150, 160, 171, 183, 184, 179])],
  "one slow fix (MTTR 25.5 s)": [group("regional", [25.5])],
  "small, linear (MTTR up to 18.6 s)": [group("regional", [3.4, 6.2, 18.6])],
  "all the same value": [group("regional", [7, 7, 7])],
  "a long time (10 hours)": [group("global", [30, 90, 36000])],
};

describe("Distribution axis", () => {
  for (const [name, groups] of Object.entries(SHAPES)) {
    it(`ends on a label that reaches the largest value: ${name}`, () => {
      const { container } = render(<Distribution groups={groups} ariaLabel="test" />);
      const ticks = axis(container);
      const largest = Math.max(...dots(container));
      expect(ticks.length).toBeGreaterThan(1);
      expect(Math.max(...ticks)).toBeGreaterThanOrEqual(largest);
      expect(Number(container.querySelector("[data-chart=distribution]")?.getAttribute("data-axis-max"))).toBe(Math.max(...ticks));
    });
  }

  it("keeps the labels in increasing order, with no label drawn twice", () => {
    const { container } = render(<Distribution groups={SHAPES["wide, as on the live account (MTTD 0 s to 184 s)"] ?? []} ariaLabel="test" />);
    const ticks = axis(container);
    expect(ticks).toEqual([...new Set(ticks)].sort((a, b) => a - b));
  });

  it("draws an empty chart without a crash", () => {
    const { container } = render(<Distribution groups={[group("none", [])]} ariaLabel="test" />);
    expect(container.querySelectorAll(".dist-dot").length).toBe(0);
    expect(axis(container).length).toBeGreaterThan(0);
  });
});
