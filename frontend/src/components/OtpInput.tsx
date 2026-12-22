import { useRef } from 'react';

interface OtpInputProps {
  value: string;
  onChange: (next: string) => void;
  disabled?: boolean;
  label?: string;
}

export default function OtpInput({
  value,
  onChange,
  disabled = false,
  label = '6-digit verification code',
}: OtpInputProps) {
  const refs = useRef<Array<HTMLInputElement | null>>([]);
  const digits = Array.from({ length: 6 }, (_, i) => value[i] ?? '');

  function updateAt(index: number, char: string) {
    const next = [...digits];
    next[index] = char;
    onChange(next.join(''));
  }

  function focusIndex(index: number) {
    const clamped = Math.max(0, Math.min(5, index));
    refs.current[clamped]?.focus();
    refs.current[clamped]?.select();
  }

  function handleChange(index: number, raw: string) {
    const clean = raw.replace(/\D/g, '');
    if (!clean) {
      updateAt(index, '');
      return;
    }

    if (clean.length > 1) {
      const merged = [...digits];
      for (let offset = 0; offset < clean.length && index + offset < 6; offset += 1) {
        merged[index + offset] = clean[offset];
      }
      onChange(merged.join(''));
      focusIndex(Math.min(5, index + clean.length));
      return;
    }

    updateAt(index, clean);
    if (index < 5) {
      focusIndex(index + 1);
    }
  }

  function handleKeyDown(index: number, e: React.KeyboardEvent<HTMLInputElement>) {
    if (e.key === 'Backspace') {
      if (digits[index]) {
        e.preventDefault();
        updateAt(index, '');
      } else if (index > 0) {
        e.preventDefault();
        updateAt(index - 1, '');
        focusIndex(index - 1);
      }
      return;
    }
    if (e.key === 'ArrowLeft' && index > 0) {
      e.preventDefault();
      focusIndex(index - 1);
    }
    if (e.key === 'ArrowRight' && index < 5) {
      e.preventDefault();
      focusIndex(index + 1);
    }
  }

  function handlePaste(index: number, e: React.ClipboardEvent<HTMLInputElement>) {
    const pasted = e.clipboardData.getData('text').replace(/\D/g, '').slice(0, 6);
    if (!pasted) return;
    e.preventDefault();
    const next = [...digits];
    for (let offset = 0; offset < pasted.length && index + offset < 6; offset += 1) {
      next[index + offset] = pasted[offset];
    }
    onChange(next.join(''));
    focusIndex(Math.min(5, index + pasted.length - 1));
  }

  return (
    <div role="group" aria-label={label} className="grid grid-cols-6 gap-2 sm:gap-2.5">
      {digits.map((digit, index) => (
        <input
          key={index}
          ref={(el) => {
            refs.current[index] = el;
          }}
          type="text"
          inputMode="numeric"
          autoComplete={index === 0 ? 'one-time-code' : 'off'}
          maxLength={1}
          disabled={disabled}
          aria-label={`Digit ${index + 1} of 6`}
          value={digit}
          onChange={(e) => handleChange(index, e.target.value)}
          onKeyDown={(e) => handleKeyDown(index, e)}
          onPaste={(e) => handlePaste(index, e)}
          onFocus={(e) => e.currentTarget.select()}
          className="field-input h-12 px-0 text-center font-mono text-lg font-semibold tracking-normal focus:border-pine-600 focus:ring-2 focus:ring-pine-600/20 disabled:opacity-60"
        />
      ))}
    </div>
  );
}
