import { Component, type ErrorInfo, type ReactNode } from 'react';

interface State {
  hasError: boolean;
}

export class ErrorBoundary extends Component<{ children: ReactNode }, State> {
  state: State = { hasError: false };

  static getDerivedStateFromError(): State {
    return { hasError: true };
  }

  componentDidCatch(_err: Error, _info: ErrorInfo) {
    // Error intentionally swallowed from UI leak; show calm recovery screen.
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen bg-[#000000] text-white flex items-center justify-center px-6">
          <div className="surface-card p-8 max-w-md text-center space-y-4">
            <p className="caption-3 font-mono text-[#8A8A8A]">500</p>
            <h1 className="heading-4 text-white">Unexpected application error</h1>
            <p className="body-6 text-[#B3B3B3]">
              Reload the page to restore your local workspace. No document data left your browser.
            </p>
            <button
              type="button"
              onClick={() => window.location.reload()}
              className="btn-primary"
            >
              Reload application
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}
