import { useCallback, useEffect, useRef, useState } from 'react';

/**
 * Reveals steps one at a time so a static trace can be played back like a
 * simulation. Before the first play every step is visible (useful for reading
 * a trace immediately or in tests); changing `resetKey` restores that state.
 */
export function useSimulationPlayback(total: number, resetKey: string, stepDelay = 560) {
  const [playing, setPlaying] = useState(false);
  const [revealed, setRevealed] = useState(total);
  const [hasPlayed, setHasPlayed] = useState(false);
  const timers = useRef<number[]>([]);

  const clearTimers = useCallback(() => {
    timers.current.forEach((id) => window.clearTimeout(id));
    timers.current = [];
  }, []);

  useEffect(() => {
    clearTimers();
    setPlaying(false);
    setRevealed(total);
    setHasPlayed(false);
  }, [resetKey, total, clearTimers]);

  useEffect(() => clearTimers, [clearTimers]);

  const play = useCallback(() => {
    clearTimers();
    const reduced = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches ?? false;
    setHasPlayed(true);
    if (reduced) {
      setRevealed(total);
      setPlaying(false);
      return;
    }
    setRevealed(0);
    setPlaying(true);
    for (let index = 1; index <= total; index += 1) {
      timers.current.push(
        window.setTimeout(() => {
          setRevealed(index);
          if (index === total) setPlaying(false);
        }, 180 + index * stepDelay)
      );
    }
  }, [clearTimers, stepDelay, total]);

  return { playing, revealed, hasPlayed, play };
}
