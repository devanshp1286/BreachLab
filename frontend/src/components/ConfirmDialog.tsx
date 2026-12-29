import { useEffect, useId, useRef, useState } from "react";
import type { FormEvent } from "react";
import { ErrorBanner } from "./ErrorBanner";

/**
 * Accessible native modal confirmation dialog.
 * Puts autofocus on Cancel for destructive confirmations.
 */
export function ConfirmDialog({
  open,
  title,
  description,
  confirmLabel,
  danger = true,
  requireTypedValue,
  typedLabel,
  error,
  busy = false,
  onConfirm,
  onClose,
}: {
  open: boolean;
  title: string;
  description: string;
  confirmLabel: string;
  danger?: boolean;
  requireTypedValue?: string;
  typedLabel?: string;
  error?: unknown;
  busy?: boolean;
  onConfirm: () => Promise<void> | void;
  onClose: () => void;
}) {
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const titleId = useId();
  const inputId = useId();
  const [typed, setTyped] = useState("");

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if (open) {
      setTyped("");
      if (!dialog.open) {
        dialog.showModal();
      }
    } else if (dialog.open) {
      dialog.close();
      dialog.returnValue = "";
    }
  }, [open]);

  const handleClose = () => {
    if (dialogRef.current) {
      dialogRef.current.returnValue = "";
    }
    if (open) {
      onClose();
    }
  };

  const canConfirm = !requireTypedValue || typed === requireTypedValue;

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!canConfirm || busy) return;
    await onConfirm();
  };

  return (
    <dialog ref={dialogRef} aria-labelledby={titleId} onClose={handleClose}>
      <form onSubmit={handleSubmit} className="p-6 flex flex-col gap-4">
        <div>
          <h1 id={titleId} className="text-lg font-semibold text-[#e6edf6]">
            {title}
          </h1>
          <p className="mt-1 text-sm text-[#93a4bc]">{description}</p>
        </div>

        <ErrorBanner error={error} />

        {requireTypedValue ? (
          <div className="flex flex-col gap-1.5">
            <label htmlFor={inputId} className="text-sm font-medium text-[#e6edf6]">
              {typedLabel || `Type "${requireTypedValue}" to confirm`}
            </label>
            <input
              id={inputId}
              name="confirmation"
              type="text"
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              className="bl-input bl-mono"
              value={typed}
              onChange={(e) => setTyped(e.target.value)}
              required
            />
          </div>
        ) : null}

        <div className="flex justify-end gap-2 pt-2">
          <button
            type="button"
            className="bl-btn bl-btn-secondary"
            autoFocus
            disabled={busy}
            onClick={() => dialogRef.current?.close()}
          >
            Cancel
          </button>
          <button
            type="submit"
            className={`bl-btn ${danger ? "bl-btn-danger" : "bl-btn-primary"}`}
            disabled={!canConfirm || busy}
          >
            {busy ? "Processing..." : confirmLabel}
          </button>
        </div>
      </form>
    </dialog>
  );
}
