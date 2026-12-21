import type { ReactNode } from "react";
import type { IconName } from "../components/Icon";
import { Alerts } from "../pages/Alerts";
import { PathsRoute } from "../pages/AttackPaths";
import { Findings } from "../pages/Findings";
import { AutoResponse } from "../pages/AutoResponse";
import { Mitre } from "../pages/Mitre";
import { Overview } from "../pages/Overview";
import { Provenance } from "../pages/Provenance";
import { Response } from "../pages/Response";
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

/** The nine pages, in sidebar order. */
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
  { label: "Response", path: "/response", icon: "response", element: <Response /> },
  { label: "Auto-response", path: "/auto-response", icon: "auto", element: <AutoResponse /> },
  {
    label: "MITRE ATT&CK",
    path: "/mitre",
    icon: "mitre",
    extra: ["/mitre/:techniqueId"],
    element: <Mitre />,
  },
];
