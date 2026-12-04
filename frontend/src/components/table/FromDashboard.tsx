import { ArrowLeft } from "lucide-react";
import { useEffect, useRef } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";

/** Query keys that do not count as "the user changed a filter". */
const NEUTRAL = new Set(["from", "fromLabel", "page", "sort", "dir"]);

function signature(p: URLSearchParams): string {
  return [...p.entries()].filter(([k]) => !NEUTRAL.has(k)).map(([k, v]) => `${k}=${v}`).sort().join("&");
}

/**
 * Slim banner above the filters of a list opened from a dashboard tile ("From the dashboard: Exposed databases.
 * 4 resources.") with a way back. It goes away as soon as the user changes a filter or clears them all.
 */
export function FromDashboardBanner({ count, noun = "resources" }: { count?: number; noun?: string }) {
  const [params, setParams] = useSearchParams();
  const navigate = useNavigate();
  const active = params.get("from") === "dashboard";
  const label = params.get("fromLabel") ?? "";
  const start = useRef<string | null>(null);
  const sig = signature(params);
  useEffect(() => {
    if (!active) {
      start.current = null;
      return;
    }
    if (start.current === null) start.current = sig;
    else if (start.current !== sig)
      setParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          next.delete("from");
          next.delete("fromLabel");
          return next;
        },
        { replace: true },
      );
  }, [active, sig, setParams]);
  if (!active) return null;
  const back = () => {
    // history.state.idx is react-router's position in this tab's history (0 = the first page opened)
    if ((window.history.state?.idx ?? 0) > 0) navigate(-1);
    else navigate("/");
  };
  return (
    <div className="mb-3 flex flex-wrap items-center gap-x-3 gap-y-1 rounded-lg border border-accent/30 bg-accent/5 px-3 py-1.5 text-sm text-ink-2" role="status">
      <span>
        From the dashboard: <span className="font-medium text-ink">{label || "selected view"}</span>.{count != null ? ` ${count.toLocaleString()} ${noun}.` : ""}
      </span>
      <Link
        to="/"
        onClick={(e) => {
          e.preventDefault();
          back();
        }}
        className="ml-auto inline-flex items-center gap-1 rounded font-medium text-accent hover:underline focus:outline-none focus-visible:ring-2 focus-visible:ring-accent"
      >
        <ArrowLeft aria-hidden className="h-3.5 w-3.5" />
        Back to dashboard
      </Link>
    </div>
  );
}
