export function LoadingState({ message = "Loading data..." }) {
  return (
    <div className="state-box" role="status" aria-live="polite">
      <div className="spinner" />
      <p>{message}</p>
    </div>
  );
}

export function EmptyState({ title = "Nothing here yet", description = "", actionLabel = "", onAction }) {
  return (
    <div className="state-box empty-state">
      <h4>{title}</h4>
      {description && <p className="muted">{description}</p>}
      {actionLabel && onAction && (
        <button className="btn-primary" onClick={onAction} style={{ marginTop: 10 }}>
          {actionLabel}
        </button>
      )}
    </div>
  );
}
