import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as csv from "../lib/csv";
import { DataTable, type Column } from "./DataTable";

interface Row {
  name: string;
  score: number;
  kind: string;
}

const ROWS: Row[] = [
  { name: "bravo", score: 30, kind: "x" },
  { name: "alpha", score: 10, kind: "y" },
  { name: "charlie", score: 20, kind: "x" },
  { name: "=cmd", score: 5, kind: "y" },
];

const COLUMNS: Column<Row>[] = [
  { id: "name", header: "Name", accessor: (r) => r.name },
  { id: "score", header: "Score", accessor: (r) => r.score, kind: "number", align: "right" },
  { id: "kind", header: "Kind", accessor: (r) => r.kind, kind: "enum", hidden: true },
];

function names(): string[] {
  return screen.getAllByRole("row").slice(2).map((row) => within(row).getAllByRole("cell")[0]?.textContent ?? "");
}

function mount(props: Partial<Parameters<typeof DataTable<Row>>[0]> = {}) {
  return render(<DataTable id="t" label="Test" rows={ROWS} columns={COLUMNS} rowKey={(r) => r.name} {...props} />);
}

describe("DataTable", () => {
  let download: ReturnType<typeof vi.spyOn>;
  beforeEach(() => {
    download = vi.spyOn(csv, "downloadText").mockImplementation(() => undefined);
  });
  afterEach(() => download.mockRestore());

  it("shows every row and the counts", () => {
    const { container } = mount();
    expect(names()).toEqual(["bravo", "alpha", "charlie", "=cmd"]);
    const wrap = container.querySelector("[data-table='t']");
    expect(wrap?.getAttribute("data-total")).toBe("4");
    expect(wrap?.getAttribute("data-filtered")).toBe("4");
  });

  it("sorts ascending, then descending, then back by a click on the header", () => {
    mount();
    const header = screen.getByRole("button", { name: /Name/ });
    fireEvent.click(header);
    expect(names()).toEqual(["=cmd", "alpha", "bravo", "charlie"]);
    fireEvent.click(header);
    expect(names()).toEqual(["charlie", "bravo", "alpha", "=cmd"]);
    fireEvent.click(header);
    expect(names()).toEqual(["bravo", "alpha", "charlie", "=cmd"]);
  });

  it("sorts numbers as numbers", () => {
    mount();
    fireEvent.click(screen.getByRole("button", { name: /Score/ }));
    expect(names()).toEqual(["=cmd", "alpha", "charlie", "bravo"]);
  });

  it("filters by column text and by a number operator", () => {
    mount();
    fireEvent.change(screen.getByLabelText("Filter Name"), { target: { value: "AL" } });
    expect(names()).toEqual(["alpha"]);
    fireEvent.change(screen.getByLabelText("Filter Name"), { target: { value: "" } });
    fireEvent.change(screen.getByLabelText("Filter Score"), { target: { value: ">=20" } });
    expect(names()).toEqual(["bravo", "charlie"]);
  });

  it("searches every visible column", () => {
    mount();
    fireEvent.change(screen.getByLabelText("Search Test"), { target: { value: "char" } });
    expect(names()).toEqual(["charlie"]);
    fireEvent.change(screen.getByLabelText("Search Test"), { target: { value: "nothing" } });
    expect(screen.getByText("No rows match.")).toBeInTheDocument();
  });

  it("turns a hidden column on from the Columns menu", () => {
    mount();
    expect(screen.queryByLabelText("Filter Kind")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: /Columns/ }));
    fireEvent.click(screen.getByLabelText("Kind"));
    fireEvent.change(screen.getByLabelText("Filter Kind"), { target: { value: "y" } });
    expect(names()).toEqual(["alpha", "=cmd"]);
  });

  it("pages rows", () => {
    mount({ pageSize: 10 });
    fireEvent.change(screen.getByLabelText("Rows per page"), { target: { value: "10" } });
    expect(screen.getByText(/Page 1 of 1/)).toBeInTheDocument();
  });

  it("calls onRowClick from a click and from the keyboard", () => {
    const onRowClick = vi.fn();
    mount({ onRowClick });
    fireEvent.click(screen.getByText("alpha"));
    expect(onRowClick).toHaveBeenLastCalledWith(ROWS[1]);
    const row = screen.getByText("charlie").closest("tr") as HTMLElement;
    fireEvent.keyDown(row, { key: "Enter" });
    expect(onRowClick).toHaveBeenLastCalledWith(ROWS[2]);
  });

  it("exports the filtered, sorted rows as CSV with formula cells escaped, and as JSON", () => {
    mount({ exportName: "things" });
    fireEvent.click(screen.getByRole("button", { name: "Name" }));
    fireEvent.click(screen.getByRole("button", { name: /Export/ }));
    act(() => screen.getByRole("button", { name: /CSV/ }).click());
    expect(download).toHaveBeenCalledWith("things.csv", "Name,Score\r\n'=cmd,5\r\nalpha,10\r\nbravo,30\r\ncharlie,20\r\n", "text/csv;charset=utf-8");
    fireEvent.click(screen.getByRole("button", { name: /Export/ }));
    act(() => screen.getByRole("button", { name: /JSON/ }).click());
    const [file, body] = download.mock.calls.at(-1) as [string, string];
    expect(file).toBe("things.json");
    expect(JSON.parse(body)).toHaveLength(4);
  });
});
