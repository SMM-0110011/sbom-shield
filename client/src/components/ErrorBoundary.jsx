import { Component } from "react";

// Without this, one rendering bug leaves the user with a blank white page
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
      <div className="page-container">
        <div className="alert alert-error" role="alert">
          <span>Something went wrong while showing this page. Your data is safe.</span>
          <button className="btn-outline btn-sm" onClick={() => window.location.assign("/dashboard")}>Reload dashboard</button>
        </div>
      </div>
    );
  }
}
