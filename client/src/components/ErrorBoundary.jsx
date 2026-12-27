import { Component } from "react";

// If a component crashes while rendering, show a message instead of a blank page
export default class ErrorBoundary extends Component {
  state = { failed: false };

  static getDerivedStateFromError() {
    return { failed: true };
  }

  componentDidCatch(error) {
    console.error("UI error:", error);
  }

  render() {
    if (!this.state.failed) return this.props.children;
    return (
      <div className="state-box">
        <h4>Something went wrong</h4>
        <p className="muted">Reload the page. If it keeps happening, check the browser console.</p>
        <button className="btn-primary" onClick={() => window.location.reload()}>Reload</button>
      </div>
    );
  }
}
