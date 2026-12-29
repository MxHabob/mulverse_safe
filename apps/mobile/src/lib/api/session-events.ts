export interface SessionEndedIdentity {
  orgId: string;
  userId: string;
}

type Listener = (identity: SessionEndedIdentity) => void;
const listeners = new Set<Listener>();

export function subscribeToSessionEnded(listener: Listener): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

export function emitSessionEnded(identity: SessionEndedIdentity): void {
  for (const listener of listeners) {
    listener(identity);
  }
}
