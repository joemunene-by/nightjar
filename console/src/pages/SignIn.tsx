import { useState } from "preact/hooks";
import { ApiError, request } from "../api";
import { Mark } from "../icons";
import { Button } from "../ui";

export function SignIn({ expired, onSignedIn }: { expired: boolean; onSignedIn: (token: string) => void }) {
  const [token, setToken] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(expired ? "Your session ended because the server rejected the token. Sign in again." : null);

  const submit = async (e: Event) => {
    e.preventDefault();
    const t = token.trim();
    if (!t) {
      setError("Paste the admin token to continue.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await request("GET", "/api/v1/hosts", undefined, t);
      onSignedIn(t);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401)
        setError("The server rejected that token. Use the value of NIGHTJAR_ADMIN_TOKEN, not the agent token.");
      else if (err instanceof ApiError && err.status === 0) setError("Could not reach the Nightjar server. Check that it is running, then try again.");
      else setError("The server could not check the token right now. Look at the server log, then try again.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div class="signin">
      <form class="signin-form" onSubmit={submit} noValidate>
        <div class="brand signin-brand">
          <Mark size={24} />
          <span>Nightjar</span>
        </div>
        <h1>Sign in to the console</h1>
        <p class="muted">
          Use the admin token the server was started with. It stays in this browser tab only and is cleared when the tab closes.
        </p>
        <label class="field">
          <span class="field-label">Admin token</span>
          <input
            class="input mono"
            type="password"
            autocomplete="current-password"
            spellcheck={false}
            value={token}
            onInput={(e) => setToken((e.target as HTMLInputElement).value)}
            aria-invalid={error ? "true" : undefined}
            aria-describedby={error ? "signin-error" : undefined}
            autoFocus
          />
        </label>
        {error && (
          <p id="signin-error" class="form-error" role="alert">
            {error}
          </p>
        )}
        <Button type="submit" variant="primary" busy={busy} class="btn-block">
          {busy ? "Checking token" : "Sign in"}
        </Button>
        <p class="signin-host muted mono">{location.host}</p>
      </form>
    </div>
  );
}
