import React, { useEffect, useMemo, useRef, useState } from "react";
import { EXIT_COUNTRIES } from "../../shared/types";
import { CheckIcon } from "./Icons";

interface RegionPickerProps {
  open: boolean;
  selectedCode: string;
  onSelect: (code: string) => void;
  onClose: () => void;
}

export const RegionPicker: React.FC<RegionPickerProps> = ({
  open,
  selectedCode,
  onSelect,
  onClose,
}) => {
  const [query, setQuery] = useState("");
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (!open) {
      setQuery("");
      return;
    }
    const timer = setTimeout(() => inputRef.current?.focus(), 20);
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") {
        ev.preventDefault();
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => {
      clearTimeout(timer);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [open, onClose]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return EXIT_COUNTRIES;
    return EXIT_COUNTRIES.filter(
      (c) => c.name.toLowerCase().includes(q) || c.code.includes(q),
    );
  }, [query]);

  if (!open) return null;

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="region-picker-title"
      onClick={(ev) => {
        if (ev.target === ev.currentTarget) onClose();
      }}
    >
      <div className="modal-card">
        <h2 id="region-picker-title" className="modal-title">
          Exit region
        </h2>

        <input
          ref={inputRef}
          type="text"
          className="m3-input"
          placeholder="Filter countries..."
          aria-label="Filter exit countries"
          value={query}
          onChange={(ev) => setQuery(ev.target.value)}
        />

        <div className="modal-list" role="listbox" aria-label="Exit countries">
          {filtered.length === 0 ? (
            <div className="empty-state">No matching regions found.</div>
          ) : (
            filtered.map((country) => {
              const isSelected = country.code === selectedCode;
              return (
                <button
                  key={country.code || "auto"}
                  type="button"
                  role="option"
                  aria-selected={isSelected}
                  className={`modal-list-item${isSelected ? " selected" : ""}`}
                  onClick={() => {
                    onSelect(country.code);
                    onClose();
                  }}
                >
                  <span>
                    {country.name}
                    {country.code ? ` (${country.code.toUpperCase()})` : ""}
                  </span>
                  {isSelected && <CheckIcon />}
                </button>
              );
            })
          )}
        </div>

        <div className="modal-actions">
          <button type="button" className="btn-text" onClick={onClose}>
            Cancel
          </button>
        </div>
      </div>
    </div>
  );
};
