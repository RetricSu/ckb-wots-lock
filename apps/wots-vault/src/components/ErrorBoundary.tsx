import { Component, type ReactNode } from "react";
import { AlertTriangle } from "lucide-react";

interface ErrorBoundaryProps {
  children: ReactNode;
  resetKey?: unknown;
  title?: string;
  dismissLabel?: string;
  onDismiss?: () => void;
}

interface ErrorBoundaryState {
  hasError: boolean;
  message: string;
}

/**
 * Local React error boundary so a rendering exception inside a modal / QR card
 * never unmounts the whole desktop application or white-screens the UI.
 */
export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  state: ErrorBoundaryState = { hasError: false, message: "" };

  static getDerivedStateFromError(err: unknown): ErrorBoundaryState {
    return { hasError: true, message: err instanceof Error ? err.message : String(err) };
  }

  componentDidUpdate(prevProps: ErrorBoundaryProps) {
    if (prevProps.resetKey !== this.props.resetKey && this.state.hasError) {
      this.setState({ hasError: false, message: "" });
    }
  }

  render() {
    if (!this.state.hasError) return this.props.children;
    return (
      <div className="ok-inline-info error-boundary-card" role="alert">
        <div style={{ display: "flex", alignItems: "center", gap: 8, fontWeight: 600 }}>
          <AlertTriangle size={15} />
          <span>{this.props.title ?? "This panel encountered an error"}</span>
        </div>
        <span className="mono" style={{ wordBreak: "break-word", fontSize: 11 }}>
          {this.state.message}
        </span>
        {(this.props.onDismiss || this.props.dismissLabel) && (
          <button
            type="button"
            className="ok-btn ok-btn-sm ok-btn-secondary"
            onClick={() => {
              this.setState({ hasError: false, message: "" });
              this.props.onDismiss?.();
            }}
          >
            {this.props.dismissLabel ?? "Close"}
          </button>
        )}
      </div>
    );
  }
}
