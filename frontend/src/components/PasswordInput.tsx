import { useState } from "react";

export function PasswordInput({
  id,
  name,
  value,
  onChange,
  label,
  autoComplete,
  required = true,
  minLength,
  maxLength = 128,
  hint,
  autoFocus,
  error,
}: {
  id: string;
  name: string;
  value: string;
  onChange: (value: string) => void;
  label: string;
  autoComplete: "current-password" | "new-password";
  required?: boolean;
  minLength?: number;
  maxLength?: number;
  hint?: string;
  autoFocus?: boolean;
  error?: string | null;
}) {
  const [visible, setVisible] = useState(false);
  const hintId = hint ? `${id}-hint` : undefined;
  const errorId = error ? `${id}-error` : undefined;
  const describedBy = [hintId, errorId].filter(Boolean).join(" ") || undefined;

  return (
    <div className="flex flex-col gap-1.5">
      <div className="flex items-center justify-between gap-2">
        <label htmlFor={id} className="text-sm font-medium text-[#e6edf6]">
          {label}
          {required ? (
            <span className="ms-1 text-red-300" aria-hidden="true">
              *
            </span>
          ) : null}
        </label>
        <button
          type="button"
          className="text-xs font-medium text-sky-300 hover:text-sky-200 underline underline-offset-2"
          aria-pressed={visible}
          onClick={() => setVisible((v) => !v)}
        >
          {visible ? "Hide password" : "Show password"}
        </button>
      </div>
      {hint ? (
        <span id={hintId} className="text-xs text-[#93a4bc]">
          {hint}
        </span>
      ) : null}
      <input
        id={id}
        name={name}
        type={visible ? "text" : "password"}
        className="bl-input"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        autoComplete={autoComplete}
        required={required}
        minLength={minLength}
        maxLength={maxLength}
        autoFocus={autoFocus}
        aria-describedby={describedBy}
        aria-invalid={error ? "true" : undefined}
        enterKeyHint="done"
      />
      {error ? (
        <span id={errorId} className="text-xs text-red-300">
          {error}
        </span>
      ) : null}
    </div>
  );
}
