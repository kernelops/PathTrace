import { EmptyState, PageHeader } from "../components/layout";

/** A route whose page is built in a later stage of the UI work. The route and sidebar entry already exist. */
export function Placeholder({ title }: { title: string }) {
  return (
    <>
      <PageHeader title={title} />
      <EmptyState title={`${title} is not built yet`}>
        <p>
          This page is part of a later step of the new interface. Its data is already served at{" "}
          <code>/api</code>; the Overview, Findings and Alerts pages are ready to use.
        </p>
      </EmptyState>
    </>
  );
}
