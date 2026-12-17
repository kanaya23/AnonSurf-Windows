import React from "react";
import { ToastPayload } from "../../shared/types";

interface SnackbarProps {
  toast: ToastPayload | null;
}

export const Snackbar: React.FC<SnackbarProps> = ({ toast }) => {
  if (!toast) return null;

  return (
    <div
      className={`snackbar${toast.tone === "error" ? " error" : ""}`}
      role="status"
      aria-live="polite"
    >
      {toast.message}
    </div>
  );
};
