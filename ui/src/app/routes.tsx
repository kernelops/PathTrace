import type { ReactNode } from "react";
import type { IconName } from "../components/Icon";
import { Alerts } from "../pages/Alerts";
import { PathsRoute } from "../pages/AttackPaths";
import { Findings } from "../pages/Findings";
import { Overview } from "../pages/Overview";
import { Placeholder } from "../pages/Placeholder";
import { Provenance } from "../pages/Provenance";
import { Verification } from "../pages/Verification";

export interface RouteSpec {
  /** The sidebar label. */
  label: string;
  path: string;
  icon: IconName;
  element: ReactNode;
  /** More paths that show the same page (a detail route). */
  extra?: string[];
}

/** The nine pages, in sidebar order. A page not built yet shows a placeholder. */
export const ROUTES: RouteSpec[] = [
  { label: "Overview", path: "/", icon: "overview", element: <Overview /> },
  { label: "Findings", path: "/findings", icon: "findings", element: <Findings /> },
  {
    label: "Attack paths",
    path: "/paths",
    icon: "paths",
    extra: ["/paths/:pathId"],
    element: <PathsRoute />,
  },
  { label: "Provenance", path: "/provenance", icon: "provenance", element: <Provenance /> },
  { label: "Verification", path: "/verification", icon: "verification", element: <Verification /> },
  { label: "Alerts", path: "/alerts", icon: "alerts", element: <Alerts /> },
  { label: "Response", path: "/response", icon: "response", element: <Placeholder title="Response" /> },
  {
    label: "Auto-response",
    path: "/auto-response",
    icon: "auto",
    element: <Placeholder title="Auto-response" />,
  },
  {
    label: "MITRE ATT&CK",
    path: "/mitre",
    icon: "mitre",
    extra: ["/mitre/:techniqueId"],
    element: <Placeholder title="MITRE ATT&CK" />,
  },
];
