import { Component, type ErrorInfo, type ReactNode } from "react";

/** Keeps the menu and header on screen when a page crashes: shows a note in place of the page. Key it on the
 * route so moving to another page starts fresh. */
export class PageErrorBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false };

  static getDerivedStateFromError() {
    return { failed: true };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error("Page crashed", error, info.componentStack);
  }

  render() {
    if (!this.state.failed) return this.props.children;
    return (
      <div role="alert" className="rounded border border-sev-critical/60 bg-sev-critical/10 px-4 py-3 text-sm text-ink">
        <p className="font-medium">Something went wrong showing this page.</p>
        <p className="mt-1 text-ink-2">
          Reload to try again, or go back to the previous page.
        </p>
        <button type="button" className="mt-2 font-medium text-accent hover:underline" onClick={() => window.location.reload()}>
          Reload the page
        </button>
      </div>
    );
  }
}
